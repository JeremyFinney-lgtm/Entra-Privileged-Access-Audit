#requires -Version 7.6

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path -Parent $PSScriptRoot

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$initializerPath = Join-Path $repositoryRoot 'development\Initialize-AuditTestTenant.ps1'
$initializerText = Get-Content -LiteralPath $initializerPath -Raw
$tokens = $null
$parseErrors = $null
$initializerAst = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $initializerPath),
    [ref]$tokens,
    [ref]$parseErrors
)
Assert-True (-not $parseErrors.Count) 'Test initializer did not parse.'
$initializerParameters = @($initializerAst.ParamBlock.Parameters.Name.VariablePath.UserPath)
foreach ($expectedParameter in 'ApplyCisBaseline', 'CisCaTargetAllUsers', 'AllowLargeTenant', 'Force', 'RemoveObsolete') {
    Assert-True ($initializerParameters -contains $expectedParameter) "Missing test initializer parameter: -$expectedParameter"
}
Assert-True ($initializerText -match '\$TenantUserLimit = 100') 'The test initializer limit changed without updating its safety test.'
Assert-True ($initializerText -notmatch '\$ConfigureCis\s*=\s*\$true') 'CIS baseline is no longer opt-in.'

function Invoke-ModuleScenario {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'The local mocks prevent real installations and imports.')]
    param(
        [string]$ScriptName,
        [object[]]$AvailableModules,
        [bool]$RunAzure = $true,
        [bool]$Preview = $false,
        [bool]$FailInstall = $false
    )
    $source = Get-Content -LiteralPath (Join-Path $repositoryRoot $ScriptName) -Raw
    $start = $source.IndexOf('$GraphModules = @(')
    $guard = $source.IndexOf('$LoadedGraphModules = @(', $start)
    $missing = $source.IndexOf('$MissingModules = @(', $guard)
    $endMarker = if ((Split-Path -Leaf $ScriptName) -eq 'Initialize-AuditTestTenant.ps1') { '# -- Graph sign-in' } else { '$RequiredCommands = @{' }
    $end = $source.IndexOf($endMarker, $missing)
    if ($start -lt 0 -or $guard -lt 0 -or $missing -lt 0 -or $end -lt 0) {
        throw "Could not locate module setup in $ScriptName."
    }
    $setup = [scriptblock]::Create($source.Substring($start, $guard - $start) + $source.Substring($missing, $end - $missing))
    $installed = [System.Collections.Generic.List[object]]::new()
    foreach ($module in $AvailableModules) { $installed.Add($module) }
    $installCalls = [System.Collections.Generic.List[object]]::new()
    $importCalls = [System.Collections.Generic.List[object]]::new()
    $WhatIfPreference = $Preview

    function Get-Module {
        [CmdletBinding()]
        param([string]$Name, [switch]$ListAvailable)
        $installed | Where-Object { $_.Name -like $Name }
    }
    function Install-Module {
        [CmdletBinding()]
        param([string[]]$Name, [string]$RequiredVersion, [string]$Scope, [switch]$Force, [switch]$AllowClobber)
        $installCalls.Add([pscustomobject]@{
                Name = $Name; RequiredVersion = $RequiredVersion; Scope = $Scope; Force = $Force; AllowClobber = $AllowClobber
            })
        if ($FailInstall) { throw 'Simulated installation failure' }
        foreach ($moduleName in $Name) {
            $version = if ($RequiredVersion) { $RequiredVersion } else { '1.0' }
            $installed.Add([pscustomobject]@{ Name = $moduleName; Version = [version]$version })
        }
    }
    function Import-Module {
        [CmdletBinding()]
        param([string[]]$Name, [string]$RequiredVersion)
        $importCalls.Add([pscustomobject]@{ Name = $Name; RequiredVersion = $RequiredVersion })
    }

    $failure = $null
    try { . $setup } catch { $failure = $_ }
    [pscustomobject]@{
        GraphModules = $GraphModules
        GraphVersion = $GraphModuleVersion
        Installs = @($installCalls)
        Imports = @($importCalls)
        Failure = $failure
    }
}

foreach ($scriptName in @('development\Initialize-AuditTestTenant.ps1', 'Invoke-PrivilegedAccessAudit.ps1')) {
    $available = @(
        [pscustomobject]@{ Name = 'Microsoft.Graph.Authentication'; Version = [version]'2.40.0' }
        [pscustomobject]@{ Name = 'Microsoft.Graph.Groups'; Version = [version]'2.41.2' }
        [pscustomobject]@{ Name = 'Az.Accounts'; Version = [version]'1.0' }
        [pscustomobject]@{ Name = 'ImportExcel'; Version = [version]'1.0' }
    )
    $result = Invoke-ModuleScenario -ScriptName $scriptName -AvailableModules $available
    Assert-True ($null -eq $result.Failure) "$scriptName failed: $($result.Failure)"
    $graphInstalls = @($result.Installs | Where-Object { $_.Name[0] -like 'Microsoft.Graph.*' })
    Assert-True ($graphInstalls.Count -eq ($result.GraphModules.Count - 1)) "$scriptName did not install each missing Graph module."
    Assert-True (@($graphInstalls | Where-Object { $_.Name.Count -ne 1 -or $_.RequiredVersion -ne $result.GraphVersion }).Count -eq 0) "$scriptName did not pin Graph installs."
    Assert-True (@($graphInstalls | Where-Object { $_.Name[0] -eq 'Microsoft.Graph.Authentication' }).Count -eq 1) "$scriptName did not replace the missing pinned Graph version."
    Assert-True (@($graphInstalls | Where-Object { $_.Name[0] -eq 'Microsoft.Graph.Groups' }).Count -eq 0) "$scriptName reinstalled an available Graph module."
    Assert-True (@($result.Installs | Where-Object { $_.Scope -ne 'CurrentUser' -or -not $_.Force -or -not $_.AllowClobber }).Count -eq 0) "$scriptName used unexpected install options."
    $otherInstalls = @($result.Installs | Where-Object { $_.Name[0] -notlike 'Microsoft.Graph.*' })
    Assert-True ($otherInstalls.Count -eq 1 -and $otherInstalls[0].Name.Count -eq 1 -and $otherInstalls[0].Name[0] -eq 'Az.Resources') "$scriptName installed unexpected non-Graph modules."

    $availablePinned = @($result.GraphModules | ForEach-Object { [pscustomobject]@{ Name = $_; Version = [version]$result.GraphVersion } }) + @(
        [pscustomobject]@{ Name = 'Az.Accounts'; Version = [version]'1.0' }
        [pscustomobject]@{ Name = 'Az.Resources'; Version = [version]'1.0' }
        [pscustomobject]@{ Name = 'ImportExcel'; Version = [version]'1.0' }
    )
    $result = Invoke-ModuleScenario -ScriptName $scriptName -AvailableModules $availablePinned
    Assert-True ($null -eq $result.Failure -and $result.Installs.Count -eq 0) "$scriptName installed modules when all were available."
    Assert-True ($result.Imports[0].Name[0] -eq 'Microsoft.Graph.Authentication') "$scriptName imported Graph modules out of order."

    $withoutAzureResources = @($availablePinned | Where-Object { $_.Name -ne 'Az.Resources' })
    $result = Invoke-ModuleScenario -ScriptName $scriptName -AvailableModules $withoutAzureResources -FailInstall $true
    Assert-True ($result.Failure -and $result.Failure.Exception.Message -match 'Simulated installation failure') "$scriptName did not stop on a non-Graph installation failure."

    $result = Invoke-ModuleScenario -ScriptName $scriptName -AvailableModules @() -FailInstall $true
    Assert-True ($result.Failure -and $result.Failure.Exception.Message -match 'Simulated installation failure' -and $result.Imports.Count -eq 0) "$scriptName did not stop on an installation failure."
}

$result = Invoke-ModuleScenario -ScriptName 'development\Initialize-AuditTestTenant.ps1' -AvailableModules @() -RunAzure $false
Assert-True ($null -eq $result.Failure -and @($result.Installs | Where-Object { $_.Name[0] -like 'Az.*' }).Count -eq 0) 'Graph-only setup tried to install Azure modules.'

$result = Invoke-ModuleScenario -ScriptName 'development\Initialize-AuditTestTenant.ps1' -AvailableModules @() -Preview $true
Assert-True ($result.Failure -and $result.Failure.Exception.Message -match '-WhatIf cannot install them' -and $result.Installs.Count -eq 0 -and $result.Imports.Count -eq 0) 'Cleanup preview did not stop before installing missing modules.'

$result = Invoke-ModuleScenario -ScriptName 'development\Initialize-AuditTestTenant.ps1' -AvailableModules $availablePinned -Preview $true
Assert-True ($null -eq $result.Failure -and $result.Installs.Count -eq 0) 'Cleanup preview failed with all modules available.'

Write-Host 'Module installation tests passed.'
