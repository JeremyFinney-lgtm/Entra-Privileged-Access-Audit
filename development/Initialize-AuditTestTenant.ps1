<#
.SYNOPSIS
Creates or removes Entra ID and Azure test data for Invoke-PrivilegedAccessAudit.ps1.

.DESCRIPTION
Creates test users, groups, role assignments and PIM settings, then writes expected validation results. CIS baseline changes are opt-in with -ApplyCisBaseline. Uses interactive sign-in and requires an Entra role that can manage roles, groups and PIM policy; directory-role assignment requests require Privileged Role Administrator to be active. Azure Owner or User Access Administrator is only needed when SubscriptionId is supplied. Use only in a dedicated demo tenant. Setup refuses tenants with more than 100 enabled users unless -AllowLargeTenant is passed. Use -WhatIf with -Cleanup or -RemoveObsolete to preview deletions; -WhatIf is not supported during setup.

.PARAMETER SubscriptionId
Optional Azure subscription ID for Azure test resources and role assignments. If omitted, Azure-only group fixtures, modules, sign-in, resource-group and role setup, and Azure validation checks are skipped. Cleanup reads the saved subscription ID from test-tenant.state.json.

.PARAMETER Location
Azure region for the test resource group. Used only when SubscriptionId is supplied; defaults to australiaeast.

.PARAMETER GuestUpn
Optional resource-tenant UPN or email address of an existing guest account to add to a test group for the guest-admin check. Empty by default, which skips that scenario.

.PARAMETER ExcludeUpn
UPN of the admin account excluded from every CIS Conditional Access policy (CIS 5.3.x). Required with -ApplyCisBaseline. Not stored in the script; pass it on each run.

.PARAMETER ApplyCisBaseline
Apply the tenant-wide CIS Conditional Access, authentication-method and password-protection changes. Off by default.

.PARAMETER CisCaTargetAllUsers
Target the CIS Conditional Access policies at all users instead of the test scope group. Requires -ApplyCisBaseline and a dedicated test tenant.

.PARAMETER AllowLargeTenant
Allow setup in a tenant with more than 100 enabled users. Cleanup and obsolete-object removal are unaffected.

.PARAMETER Force
Skip the cleanup confirmation prompt. The dedicated-tenant confirmation and safety checks still run.

.PARAMETER RemoveObsolete
Delete only the legacy test groups that are matched by $ObsoleteGroupNames. Supports -WhatIf.

.PARAMETER Cleanup
Revert the recorded test changes from test-tenant.state.json after confirmation. The saved subscription ID is used when present; no SubscriptionId parameter is required. -Force skips only the cleanup confirmation.

.PARAMETER WhatIf
Preview cleanup without making changes. Valid with -Cleanup or -RemoveObsolete. Install required modules before using this option.

.EXAMPLE
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 -ApplyCisBaseline -ExcludeUpn 'admin@contoso.onmicrosoft.com' -SubscriptionId '<test-subscription-id>'

Creates the test fixtures, applies the opt-in CIS settings and writes development\audit-test.expected.json.

.EXAMPLE
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 -GuestUpn 'guest@fabrikam.com'

Also adds an existing guest account to a test group for the guest-admin check.

.EXAMPLE
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 -Cleanup -WhatIf

Previews the rollback recorded in test-tenant.state.json.

.NOTES
See CHANGELOG.md for version history.
#>

#requires -Version 7.6

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$SubscriptionId = '',
    [string]$Location = 'australiaeast',
    [string]$GuestUpn = '',
    [string]$ExcludeUpn = '',
    [switch]$Cleanup,
    [switch]$ApplyCisBaseline,
    [switch]$CisCaTargetAllUsers,
    [switch]$AllowLargeTenant,
    [switch]$Force,
    [switch]$RemoveObsolete
)
$PopulateStatePath = Join-Path $PSScriptRoot 'test-tenant.state.json'
$LegacyRootPopulateStatePath = Join-Path (Split-Path -Parent $PSScriptRoot) 'test-tenant.state.json'
# State files written before v4.9 used the old name.
$LegacyPopulateStatePaths = @(
    (Join-Path $PSScriptRoot 'populate.state.json')
    $LegacyRootPopulateStatePath
    (Join-Path (Split-Path -Parent $PSScriptRoot) 'populate.state.json')
)
if (-not (Test-Path -LiteralPath $PopulateStatePath)) {
    $legacyState = $LegacyPopulateStatePaths | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ($legacyState) {
        Move-Item -LiteralPath $legacyState -Destination $PopulateStatePath -WhatIf:$false -Confirm:$false
        Write-Host "Moved '$legacyState' to '$PopulateStatePath'." -ForegroundColor DarkGray
    }
}
$script:PopulateState = $null
$script:CleanupInProgress = $false
function Read-PopulateState {
    if (-not (Test-Path -LiteralPath $PopulateStatePath)) { return $null }
    try {
        $state = Get-Content -LiteralPath $PopulateStatePath -Raw | ConvertFrom-Json -AsHashtable -ErrorAction Stop
    } catch {
        throw "Could not read '$PopulateStatePath': $($_.Exception.Message)"
    }
    if (-not $state -or $state.schemaVersion -ne 1) {
        throw "Unsupported or invalid populate state file '$PopulateStatePath'."
    }
    if ($null -eq $state['changes']) { $state['changes'] = @() }
    $state
}
function Save-PopulateState {
    if (-not $script:PopulateState) { throw 'Populate state has not been initialized.' }
    if ($script:PopulateState.Contains('changes')) {
        $script:PopulateState.updatedAt = (Get-Date).ToUniversalTime().ToString('o')
    }
    $temporaryPath = "$PopulateStatePath.$PID.$([guid]::NewGuid().ToString('N')).tmp"
    $json = $script:PopulateState | ConvertTo-Json -Depth 30
    try {
        [System.IO.File]::WriteAllText($temporaryPath, $json, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::Move($temporaryPath, $PopulateStatePath, $true)
    } finally {
        if (Test-Path -LiteralPath $temporaryPath) {
            Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
        }
    }
}
function Add-PopulateStateChange {
    param(
        [Parameter(Mandatory)][string]$Type,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Details
    )
    if (-not $script:PopulateState) { throw 'Populate state has not been initialized.' }
    $existing = @($script:PopulateState.changes | Where-Object {
            $_.type -eq $Type -and $_.key -ceq $Key -and $_.status -eq 'applied'
        } | Select-Object -Last 1)
    if ($existing.Count) { return $existing[0] }
    $change = [ordered]@{
        id         = [guid]::NewGuid().ToString('D')
        type       = $Type
        key        = $Key
        status     = 'applied'
        recordedAt = (Get-Date).ToUniversalTime().ToString('o')
        details    = $Details
    }
    $script:PopulateState.changes = @($script:PopulateState.changes) + @($change)
    Save-PopulateState
    $change
}
function Remove-PopulateStateChange {
    param([Parameter(Mandatory)][string]$Id)
    $change = @($script:PopulateState.changes | Where-Object { $_.id -eq $Id }) | Select-Object -First 1
    if (-not $change) { throw "Populate state change '$Id' was not found." }
    $script:PopulateState.changes = @($script:PopulateState.changes | Where-Object { $_.id -ne $Id })
    Save-PopulateState
}
function Complete-PopulateState {
    $script:PopulateState = [ordered]@{
        schemaVersion = 1
        tenantId      = $script:PopulateState.tenantId
        tenantName    = $script:PopulateState.tenantName
        defaultDomain = $script:PopulateState.defaultDomain
    }
    Save-PopulateState
}
function Get-PopulateStateChange {
    param(
        [Parameter(Mandatory)][string]$Type,
        [Parameter(Mandatory)][string]$Key
    )
    $stateEntries = @($script:PopulateState.changes | Where-Object {
            $_.type -eq $Type -and $_.key -ceq $Key -and $_.status -eq 'applied'
        } | Select-Object -Last 1)
    if ($stateEntries.Count) { return $stateEntries[-1] }
    $null
}
function Initialize-PopulateState {
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$TenantName,
        [Parameter(Mandatory)][string]$DefaultDomain,
        [Parameter(Mandatory)][string]$Prefix,
        [string]$SubscriptionId,
        $ExistingState
    )
    if ($ExistingState) {
        if ($ExistingState.tenantId -ne $TenantId) {
            throw "The state file belongs to tenant '$($ExistingState.tenantId)', not the connected tenant '$TenantId'."
        }
        if ($ExistingState['prefix'] -and $ExistingState['prefix'] -ne $Prefix) {
            $pendingChanges = @($ExistingState.changes | Where-Object { $_.status -eq 'applied' })
            if ($pendingChanges.Count) { throw 'Cannot change the test prefix while the state file contains unapplied cleanup entries.' }
        }
        $script:PopulateState = $ExistingState
        if ($SubscriptionId -and $ExistingState['subscriptionId'] -and $SubscriptionId -ne $ExistingState['subscriptionId']) {
            $pendingChanges = @($ExistingState.changes | Where-Object { $_.status -eq 'applied' })
            if ($pendingChanges.Count) { throw 'Cannot change the Azure subscription while the state file contains unapplied cleanup entries.' }
        }
    } else {
        $script:PopulateState = [ordered]@{
            schemaVersion = 1
            tenantId      = $TenantId
            tenantName    = $TenantName
            defaultDomain = $DefaultDomain
            prefix        = $Prefix
            subscriptionId = $SubscriptionId
            createdAt     = (Get-Date).ToUniversalTime().ToString('o')
            changes       = @()
        }
    }
    $script:PopulateState.tenantId = $TenantId
    $script:PopulateState.tenantName = $TenantName
    $script:PopulateState.defaultDomain = $DefaultDomain
    $script:PopulateState.prefix = $Prefix
    if ($SubscriptionId) { $script:PopulateState.subscriptionId = $SubscriptionId }
    $script:PopulateState.status = 'populating'
    Save-PopulateState
}
function Register-PopulateGraphObject {
    param(
        [Parameter(Mandatory)][ValidateSet('groups', 'users')][string]$Collection,
        [Parameter(Mandatory)]$Object,
        [switch]$Adopted
    )
    $objectId = [string]$Object.PSObject.Properties['id']?.Value
    if (-not $objectId) { throw "Cannot register a $Collection object without an id." }
    Add-PopulateStateChange -Type 'GraphObject' -Key "$Collection|$objectId" -Details @{
        collection       = $Collection
        id               = $objectId
        displayName      = [string]$Object.PSObject.Properties['displayName']?.Value
        userPrincipalName = [string]$Object.PSObject.Properties['userPrincipalName']?.Value
        adopted          = [bool]$Adopted
    } | Out-Null
}
$StartupState = Read-PopulateState
if ($Cleanup -and -not $StartupState) {
    throw "No '$PopulateStatePath' was found. Run populate before cleanup so it can record the test resources."
}
if ($Cleanup -and $SubscriptionId -and $StartupState['subscriptionId'] -and $SubscriptionId -ne $StartupState['subscriptionId']) {
    throw "-SubscriptionId '$SubscriptionId' does not match the subscription recorded in '$PopulateStatePath'."
}
if ($Cleanup -and -not $SubscriptionId) { $SubscriptionId = [string]$StartupState['subscriptionId'] }
$ResourceGroupName = 'rg-pim-report-test' # Azure test resource group.
$ExpectedResultsPath = Join-Path $PSScriptRoot 'audit-test.expected.json' # Expected-results JSON path.
$LegacyRootExpectedResultsPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'audit-test.expected.json'
if (-not (Test-Path -LiteralPath $ExpectedResultsPath) -and (Test-Path -LiteralPath $LegacyRootExpectedResultsPath)) {
    Move-Item -LiteralPath $LegacyRootExpectedResultsPath -Destination $ExpectedResultsPath -WhatIf:$false -Confirm:$false
    Write-Host "Moved '$LegacyRootExpectedResultsPath' to '$ExpectedResultsPath'." -ForegroundColor DarkGray
}
$TenantUserLimit = 100 # Setup refuses larger tenants unless -AllowLargeTenant is passed.
$Prefix = 'PIM Report Test' # Prefix for seeded objects.
$DynamicGroupName = 'Dyn - Non Prefix Test Users' # Dynamic test-group name.
$Tier0TestRole = 'Intune Administrator' # Tenant-wide PIM policy target.
$GroupMaxActivation = 'PT4H' # Group PIM maximum activation.
$RoleMaxActivation = 'PT2H' # Entra role PIM maximum activation.
$EligibleDuration = 'P180D' # Eligible assignment lifetime.
$ActiveDuration = 'P90D' # Active assignment lifetime.
$RenewWithinDays = 14 # Renew schedules near expiry.
$CisAllowedCountries = @('AU') # CIS 5.2.2.15: sign-ins from other countries are blocked. ISO 3166-1 alpha-2 codes.
$CisSignInFrequencyHours = 4 # CIS 5.2.2.4: admin sign-in frequency.
$CisReauthDays = 7 # CIS 5.2.2.13: periodic reauthentication.
$CisBannedPasswords = @('pimreport', 'pim report') # CIS 5.2.3.2: custom banned password terms (1,000 maximum). Replace with organisation terms.
$CisLockoutThreshold = 10 # CIS 5.2.3.8: failed sign-ins before lockout (10 or fewer).
$CisLockoutDurationSeconds = 60 # CIS 5.2.3.9: lockout duration in seconds (60 or more).
$RunAzure = -not [string]::IsNullOrWhiteSpace($SubscriptionId)
$ScriptName, $ScriptVersion = 'Initialize-AuditTestTenant.ps1', '4.13'
$RequiredGraphScopes = @(
    'Group.ReadWrite.All', 'RoleManagement.ReadWrite.Directory',
    'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
    'RoleManagementPolicy.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.Directory',
    'User.ReadWrite.All', 'Directory.Read.All', 'AuditLog.Read.All'
)
$CleanupMode = $Cleanup -or $RemoveObsolete
if ($CisCaTargetAllUsers -and -not $ApplyCisBaseline) {
    throw '-CisCaTargetAllUsers requires -ApplyCisBaseline.'
}
if ($WhatIfPreference -and -not $CleanupMode) {
    throw '-WhatIf works only with -Cleanup or -RemoveObsolete: populate calls Graph directly, so its changes would still be made.'
}
# Cleanup refuses to delete objects that Conditional Access or entitlement management still reference.
if ($CleanupMode) { $RequiredGraphScopes += 'Policy.Read.ConditionalAccess', 'Policy.Read.All', 'EntitlementManagement.Read.All' }
# CIS changes need write scopes. Cleanup needs them only when the state file holds CIS changes to revert.
$CisChangeTypes = @('ConditionalAccessPolicy', 'NamedLocation', 'DirectorySetting', 'AuthenticationMethodConfiguration', 'AuthenticationMethodsPolicy')
if (($ApplyCisBaseline -and -not $CleanupMode) -or ($StartupState -and @($StartupState['changes'] | Where-Object { $_.type -in $CisChangeTypes }).Count)) {
    $RequiredGraphScopes += 'Policy.ReadWrite.ConditionalAccess', 'Policy.ReadWrite.AuthenticationMethod', 'Directory.ReadWrite.All'
}
# Every group populate creates. -Cleanup deletes exactly these names and -DynamicGroupName; -RemoveObsolete deletes $ObsoleteGroupNames.
$GroupNames = [ordered]@{
    Pattern2              = "$Prefix Pattern 2 - Entra Active PIM Members"
    Pattern1              = "$Prefix Pattern 1 - Entra Eligible Permanent Members"
    Pattern3              = "$Prefix Pattern 3 - Azure PIM Members"
    Pattern4              = "$Prefix Pattern 4 - Standard Permanent Members"
    AzureSubscription     = "$Prefix Azure Subscription Reader"
    AzureRoot             = "$Prefix Azure Root MG Reader"
    AzureEligible         = "$Prefix Azure Eligible"
    AzureActive           = "$Prefix Azure Active"
    AzurePrivileged       = "$Prefix Azure Privileged Contributor"
    AzureRoleAssignable   = "$Prefix Azure Plus Entra Role Assignable"
    AzurePimMembers       = "$Prefix Azure Subscription PIM Members"
    AzurePimNoPermanent   = "$Prefix Azure PIM Active No Permanent Members"
    EmptyAzure            = "$Prefix Azure Empty No Members"
    PrefixOnly            = "$Prefix Prefix Only No Roles"
    Tier0                 = "$Prefix Tier0 Eligible PIM Members"
    NestedChild           = "$Prefix Nested Child"
    RoleAssignableNoRoles = "$Prefix Role Assignable No Roles"
    FaultyPim             = "$Prefix Faulty PIM Group Permanent Member"
    AccessPackage         = "$Prefix Access Package Delivered"
    ActiveRoleNoPim       = "$Prefix Active Role No PIM Groups"
    CisScope              = "$Prefix CIS CA Scope"
}
$ObsoleteGroupNames = @("$Prefix Entra Active", "$Prefix Entra Eligible")
Write-Host "Running $ScriptName version $ScriptVersion" -ForegroundColor Cyan
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# -- Module version guard -- Every Microsoft.Graph.* submodule must resolve to ONE version. Graph 2.41.0+ isolates its sign-in dependencies from Az; -RequiredVersion accepts only a SINGLE module name, so install/import are looped one module at a time.
$GraphModules = @(
    'Microsoft.Graph.Authentication', 'Microsoft.Graph.Groups', 'Microsoft.Graph.Users',
    'Microsoft.Graph.Identity.DirectoryManagement', 'Microsoft.Graph.Identity.Governance'
)
$AzureModules = if ($RunAzure) { @('Az.Accounts', 'Az.Resources') } else { @() }
$GraphModuleVersion = '2.41.2'
$LoadedGraphModules = @(Get-Module -Name 'Microsoft.Graph.*' | Where-Object {
        $_.Version -ne [version]$GraphModuleVersion
    })
$LoadedGraphAsm = [AppDomain]::CurrentDomain.GetAssemblies() | Where-Object {
    $_.GetName().Name -eq 'Microsoft.Graph.Authentication'
} | Select-Object -First 1
if ($LoadedGraphModules.Count -or ($LoadedGraphAsm -and $LoadedGraphAsm.GetName().Version.ToString(3) -ne $GraphModuleVersion)) {
    $found = @(@($LoadedGraphModules | ForEach-Object { "$($_.Name) v$($_.Version)" }) + @(if ($LoadedGraphAsm) {
                "assembly Microsoft.Graph.Authentication v$($LoadedGraphAsm.GetName().Version)"
            }) | Where-Object { $_ })
    throw "Microsoft.Graph is already loaded at a version other than v${GraphModuleVersion} ($($found -join '; ')). .NET cannot unload assemblies: close this PowerShell window, open a new PowerShell 7.6 session, and rerun this script."
}
# Another module's sign-in libraries in this process make Connect-MgGraph fail ('Entry point was not found' = foreign native msalruntime resolved by name); neither can be unloaded.
$GraphModuleBase = [string](Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication' | Where-Object {
        $_.Version -eq [version]$GraphModuleVersion
    } | Select-Object -First 1 -ExpandProperty ModuleBase)
$IsGraphOwned = {
    param([string]$Path)
    [bool]($GraphModuleBase -and $Path -and $Path.StartsWith($GraphModuleBase, [System.StringComparison]::OrdinalIgnoreCase))
}
$NativeMsal = @((Get-Process -Id $PID).Modules | Where-Object { $_.ModuleName -like 'msalruntime*' })
$ForeignIdentityLibs = @(@(if ($NativeMsal.Count -and -not @($NativeMsal | Where-Object { & $IsGraphOwned $_.FileName }).Count) {
            $NativeMsal | ForEach-Object { "native $($_.FileName)" }
        }) + @(if (!$LoadedGraphAsm) {
            [System.Runtime.Loader.AssemblyLoadContext]::Default.Assemblies | Where-Object {
                $_.GetName().Name -like 'Microsoft.Identity.Client*' -and -not (& $IsGraphOwned $_.Location)
            } | ForEach-Object {
                "$($_.GetName().Name) v$($_.GetName().Version) ($($_.Location))"
            }
        }))
if ($ForeignIdentityLibs.Count) {
    throw "Another module has already loaded conflicting Microsoft sign-in libraries into this PowerShell session:`n  - $($ForeignIdentityLibs -join "`n  - ")`nConnect-MgGraph may fail, and .NET cannot unload them. Open a new PowerShell 7.6 session, or run: pwsh -NoProfile -File '.\development\Initialize-AuditTestTenant.ps1' ..."
}
$MissingModules = @($AzureModules | Where-Object { !(Get-Module -ListAvailable -Name $_) })
$MissingGraphModules = @($GraphModules | Where-Object {
        $m = $_
        !(@(Get-Module -ListAvailable -Name $m) | Where-Object { $_.Version -eq [version]$GraphModuleVersion })
    })  # Get-Module has NO -RequiredVersion; filter on .Version
if (($MissingGraphModules.Count -or $MissingModules.Count) -and $WhatIfPreference) {
    $installCommands = @(@($MissingGraphModules | ForEach-Object {
                "Install-Module -Name $_ -RequiredVersion $GraphModuleVersion -Scope CurrentUser"
            }) + @(if ($MissingModules.Count) { "Install-Module -Name $($MissingModules -join ', ') -Scope CurrentUser" }))
    throw "Required PowerShell modules are missing. -WhatIf cannot install them; install them before running the preview:`n  $($installCommands -join "`n  ")"
}
if ($MissingGraphModules.Count) {
    Write-Host "Aligning Graph modules to v${GraphModuleVersion}: $($MissingGraphModules -join ', ')" -ForegroundColor Yellow
    foreach ($m in $MissingGraphModules) {
        Install-Module -Name $m -RequiredVersion $GraphModuleVersion -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    }
}  # one name per call: -RequiredVersion rejects arrays
$StaleGraphVersions = @(Get-Module -ListAvailable -Name 'Microsoft.Graph.*' | Where-Object {
        $GraphModules -contains $_.Name -and $_.Version -ne [version]$GraphModuleVersion
    } | Select-Object -ExpandProperty Version | Sort-Object -Unique)
if ($StaleGraphVersions.Count) {
    Write-Host "Other Microsoft.Graph versions are installed ($($StaleGraphVersions -join ', ')); this session pins v$GraphModuleVersion. To remove them: Get-Module -ListAvailable Microsoft.Graph*|Where-Object Version -ne '$GraphModuleVersion'|ForEach-Object { Uninstall-Module -Name `$_.Name -RequiredVersion `$_.Version -Force }" -ForegroundColor DarkYellow
}
foreach ($m in $GraphModules) {
    Import-Module -Name $m -RequiredVersion $GraphModuleVersion -ErrorAction Stop
}  # ordered loop: Authentication is element 0 and MUST bind first
if ($MissingModules.Count) {
    Write-Host "Installing missing module(s): $($MissingModules -join ', ')" -ForegroundColor Yellow
    Install-Module -Name $MissingModules -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
}
# -- Graph sign-in -- Reuses a sufficient process context or signs in interactively.
# Use Invoke-MgGraphRequest instead of generated cmdlets; the Graph 2.40 cmdlets failed intermittently on PowerShell 7.6 / .NET 10.
function Invoke-Graph {
    param(
        [string]$Method = 'GET',
        [Parameter(Mandatory)][string]$Path,
        $Body,
        [string]$Version = 'v1.0'
    )
    $params = @{ Method = $Method; Uri = "https://graph.microsoft.com/$Version/$Path"; OutputType = 'PSObject'; ErrorAction = 'Stop' }
    if ($null -ne $Body) {
        $params.Body = $Body | ConvertTo-Json -Depth 8
        $params.ContentType = 'application/json'
    }
    $userPatchMatch = [regex]::Match($Path, '^users/(?<id>[^/?]+)$')
    $accountEnabledBefore = $null
    if ($script:PopulateState -and -not $script:CleanupInProgress -and $Method -ieq 'PATCH' -and $userPatchMatch.Success -and $Body -is [System.Collections.IDictionary] -and $Body.Contains('accountEnabled')) {
        $userBefore = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users/$($userPatchMatch.Groups['id'].Value)?`$select=accountEnabled" -OutputType PSObject -ErrorAction Stop
        $accountEnabledBefore = [bool]$userBefore.accountEnabled
    }
    $result = Invoke-MgGraphRequest @params
    if ($script:PopulateState -and -not $script:CleanupInProgress) {
        if ($Method -ieq 'POST' -and $Path -in @('groups', 'users')) {
            Register-PopulateGraphObject -Collection $Path -Object $result
        } else {
            $collectionReferenceMatch = [regex]::Match($Path, '^groups/(?<groupId>[^/]+)/(?<relationship>members|owners)/\$ref$')
            $itemReferenceMatch = [regex]::Match($Path, '^groups/(?<groupId>[^/]+)/(?<relationship>members|owners)/(?<itemId>[^/]+)/\$ref$')
            if ($Method -ieq 'POST' -and $collectionReferenceMatch.Success -and $Body -is [System.Collections.IDictionary]) {
                $targetMatch = [regex]::Match([string]$Body['@odata.id'], '/directoryObjects/(?<id>[^/?]+)$')
                if ($targetMatch.Success) {
                    $relationship = $collectionReferenceMatch.Groups['relationship'].Value
                    $type = if ($relationship -eq 'owners') { 'GroupOwnerAdded' } else { 'GroupMemberAdded' }
                    $targetField = if ($relationship -eq 'owners') { 'ownerId' } else { 'memberId' }
                    Add-PopulateStateChange -Type $type -Key "$($collectionReferenceMatch.Groups['groupId'].Value)|$($targetMatch.Groups['id'].Value)" -Details @{
                        groupId = $collectionReferenceMatch.Groups['groupId'].Value
                        $targetField = $targetMatch.Groups['id'].Value
                    } | Out-Null
                }
            } elseif ($Method -ieq 'DELETE' -and $itemReferenceMatch.Success) {
                $relationship = $itemReferenceMatch.Groups['relationship'].Value
                $type = if ($relationship -eq 'owners') { 'GroupOwnerRemoved' } else { 'GroupMemberRemoved' }
                $targetField = if ($relationship -eq 'owners') { 'ownerId' } else { 'memberId' }
                Add-PopulateStateChange -Type $type -Key "$($itemReferenceMatch.Groups['groupId'].Value)|$($itemReferenceMatch.Groups['itemId'].Value)" -Details @{
                    groupId = $itemReferenceMatch.Groups['groupId'].Value
                    $targetField = $itemReferenceMatch.Groups['itemId'].Value
                } | Out-Null
            } elseif ($Method -ieq 'PATCH' -and $userPatchMatch.Success -and $Body -is [System.Collections.IDictionary] -and $Body.Contains('accountEnabled') -and $null -ne $accountEnabledBefore -and $accountEnabledBefore -ne [bool]$Body['accountEnabled']) {
                $userId = $userPatchMatch.Groups['id'].Value
                Add-PopulateStateChange -Type 'UserAccountEnabled' -Key $userId -Details @{
                    userId = $userId
                    before = $accountEnabledBefore
                } | Out-Null
            }
        }
    }
    $result
}
# REST errors carry Graph's explanation in ErrorDetails, not in the exception message.
function Get-GraphErrorText {
    param($ErrorRecord)
    "$($ErrorRecord.Exception.Message)$(if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { " $($ErrorRecord.ErrorDetails.Message)" })"
}
function Get-GraphItems {
    param(
        [Parameter(Mandatory)][string]$Path,
        [string]$Version = 'v1.0'
    )
    $uri = "https://graph.microsoft.com/$Version/$Path"
    while ($uri) {
        $r = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject -ErrorAction Stop
        foreach ($item in @($r.PSObject.Properties['value']?.Value)) {
            if ($null -ne $item) { $item }
        }
        $uri = $r.PSObject.Properties['@odata.nextLink']?.Value
    }
}
function Get-UserByUpn {
    param([Parameter(Mandatory)][string]$Upn)
    $filter = [uri]::EscapeDataString("userPrincipalName eq '$($Upn -replace "'", "''")'")
    @(Get-GraphItems "users?`$filter=$filter&`$select=id,displayName,userPrincipalName,accountEnabled") | Select-Object -First 1
}
function Get-GuestByUpnOrMail {
    param([Parameter(Mandatory)][string]$Identity)
    $escapedIdentity = $Identity -replace "'", "''"
    foreach ($property in @('userPrincipalName', 'mail')) {
        $filter = [uri]::EscapeDataString("$property eq '$escapedIdentity'")
        $guestMatches = @(Get-GraphItems "users?`$filter=$filter&`$select=id,displayName,userPrincipalName,mail,userType" | Where-Object {
                [string]$_.userType -ieq 'Guest'
            })
        if ($guestMatches.Count -gt 1) {
            throw "More than one guest matched '$Identity' by $property; pass its resource-tenant userPrincipalName."
        }
        if ($guestMatches.Count -eq 1) { return $guestMatches[0] }
    }
    $null
}
function Assert-GraphReady {
    $ctx = Get-MgContext
    $currentScopes = @(if ($ctx) { $ctx.Scopes | Where-Object { $_ } })
    if (!$currentScopes.Count) {
        Connect-MgGraph -Scopes $RequiredGraphScopes -ContextScope Process -ErrorAction Stop
        $ctx = Get-MgContext
        $currentScopes = @($ctx.Scopes | Where-Object { $_ })
    }
    $missingScopes = @($RequiredGraphScopes | Where-Object { $currentScopes -notcontains $_ })
    if ($missingScopes) {
        throw "Missing Graph scope(s): $($missingScopes -join ', '). Reconnect using Connect-MgGraph -Scopes $($RequiredGraphScopes -join ',') -ContextScope Process"
    }
    try {
        $null = Invoke-Graph -Path 'users?$top=1&$select=id,userPrincipalName,signInActivity'
    } catch {
        if ($_.Exception.Message -match 'Authentication_RequestFromUnsupportedUserRole|User is not in the allowed roles') {
            throw "The signed-in account has the required Graph scopes but does not have an Entra role that is allowed the activity. Pim with the required role. If it still doesn't work, Remove cached tokens from your profile:`nRemove-Item `"$env:LOCALAPPDATA\.IdentityService\mg.msal.cache.*`" -Force"
        }
        throw
    }
}
function Get-OrCreateGroup {
    param(
        [string]$Name,
        [bool]$RoleAssignable = $false
    )
    $filter = [uri]::EscapeDataString("displayName eq '$($Name -replace "'", "''")'")
    # A failed lookup throws rather than falling through to create a duplicate group.
    $group = @(Get-GraphItems "groups?`$filter=$filter&`$select=id,displayName,isAssignableToRole") | Select-Object -First 1
    if (!$group) {
        $mailNick = ($Name -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
        $group = Invoke-Graph -Method POST -Path 'groups' -Body @{
            displayName        = $Name
            mailEnabled        = $false
            mailNickname       = "$mailNick$([guid]::NewGuid().ToString('N').Substring(0,6))"
            securityEnabled    = $true
            isAssignableToRole = $RoleAssignable
        }
    } elseif ([bool]$group.isAssignableToRole -ne $RoleAssignable) {
        Write-Status "Group '$Name': failed: existing group has role-assignable = $([bool]$group.isAssignableToRole), expected $RoleAssignable (cannot be changed after creation)"
    }
    Register-PopulateGraphObject -Collection 'groups' -Object $group -Adopted | Out-Null
    $group
}
# Status lines are '<label>: <status>'; the part after the first ': ' drives the end-of-run summary and exit code.
$script:stepMessages = [System.Collections.Generic.List[string]]::new()
function Write-Status {
    param(
        [Parameter(Mandatory)][string]$Message,
        [string]$ForegroundColor
    )
    $null = $script:stepMessages.Add($Message)
    $color = if (($Message -split ': ', 2)[-1] -like 'failed*') { 'Yellow' } else { $ForegroundColor }
    if ($color) { Write-Host $Message -ForegroundColor $color } else { Write-Host $Message }
}
# -- Membership helper -- returns a STATUS STRING instead of swallowing the error. Role-assignable groups reject GROUP members (Entra constraint), which is exactly how the v2.5/v2.6 nested-group test failed silently.
function Add-GroupMember {
    param(
        [string]$GroupId,
        [string]$MemberId
    )
    try {
        $null = Invoke-Graph -Method POST -Path "groups/$GroupId/members/`$ref" -Body @{
            '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$MemberId"
        }
        'added'
    } catch {
        $m = Get-GraphErrorText $_
        if ($m -match 'already exist|added object references already exist') { 'already a member' } elseif ($m -match 'not supported|One or more added object references are not supported') {
            "failed: target group does not accept this member type (role-assignable groups cannot contain groups)"
        } else { "failed: $m" }
    }
}
# A time-bound PIM active member also appears in /members; removing it by reference would end the PIM assignment, so it is left alone.
function Remove-PermanentGroupMember {
    param(
        [string]$GroupId,
        [string]$MemberId
    )
    try {
        $isMember = @(Get-GraphItems "groups/$GroupId/members?`$select=id" | Where-Object { $_.id -eq $MemberId }).Count
        if (!$isMember) { return 'already absent' }
        $timeBound = @((Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '$GroupId' and principalId eq '$MemberId'" -ErrorAction Stop).value | Where-Object {
                ([string]$_.accessId) -ieq 'member' -and $_.endDateTime
            }).Count
        if ($timeBound) { return 'skipped (time-bound PIM active member)' }
        $null = Invoke-Graph -Method DELETE -Path "groups/$GroupId/members/$MemberId/`$ref"
        'removed'
    } catch {
        "failed: $(Get-GraphErrorText $_)"
    }
}
function Add-GroupOwner {
    param(
        [string]$GroupId,
        [string]$OwnerId
    )
    try {
        $null = Invoke-Graph -Method POST -Path "groups/$GroupId/owners/`$ref" -Body @{
            '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$OwnerId"
        }
        'added'
    } catch {
        $m = Get-GraphErrorText $_
        if ($m -match 'already exist') { 'already an owner' } else { "failed: $m" }
    }
}
# -- Schedule renewal -- Graph SDK objects, Graph REST hashtables and ARM payloads name the end date differently. An existing schedule ending within $RenewWithinDays is extended instead of reported as 'already exists'.
function Get-ScheduleEnd {
    param($Schedule)
    foreach ($path in @('ScheduleInfo.Expiration.EndDateTime', 'properties.endDateTime', 'endDateTime')) {
        $v = $Schedule
        foreach ($seg in $path -split '\.') {
            if ($null -eq $v) { break }
            if ($v -is [System.Collections.IDictionary]) {
                $k = $v.Keys | Where-Object { [string]$_ -ieq $seg } | Select-Object -First 1
                $v = if ($null -ne $k) { $v[$k] } else { $null }
            } else {
                $pp = $v.PSObject.Properties[$seg]
                $v = if ($pp) { $pp.Value } else { $null }
            }
        }
        if ($v) {
            try { return [datetime]$v } catch { Write-Verbose "Unparseable schedule end '$v'" }
        }
    }
    $null
}
function Get-ExistingStatus {
    param($Existing)
    $end = Get-ScheduleEnd $Existing
    if ($end -and $end -lt (Get-Date).AddDays($RenewWithinDays)) { return $null }
    "already exists$(if ($end) { " (ends $($end.ToString('yyyy-MM-dd')))" })"
}
function New-GraphSchedule {
    param(
        [string]$Path,
        [string]$PrincipalId,
        [string]$RoleDefinitionId,
        [switch]$Permanent
    )
    $duration = if ($Path -eq 'roleAssignmentScheduleRequests') { $ActiveDuration } else { $EligibleDuration }
    $action = 'adminAssign'
    try {
        $existing = @(Get-GraphItems "roleManagement/directory/$(if ($Path -eq 'roleAssignmentScheduleRequests') { 'roleAssignmentSchedules' } else { 'roleEligibilitySchedules' })?`$filter=principalId eq '$PrincipalId' and roleDefinitionId eq '$RoleDefinitionId'") | Select-Object -First 1
        if ($existing) {
            $status = Get-ExistingStatus $existing
            if ($status) {
                Add-PopulateStateChange -Type 'EntraRoleSchedule' -Key "$Path|$PrincipalId|$RoleDefinitionId|/" -Details @{
                    requestPath      = $Path
                    principalId      = $PrincipalId
                    roleDefinitionId = $RoleDefinitionId
                    directoryScopeId = '/'
                } | Out-Null
                return $status
            }
            $action = 'adminExtend'
        }
    } catch {
        Write-Host "  Existing schedule lookup failed ($($_.Exception.Message)); submitting the request anyway." -ForegroundColor DarkYellow
    }
    $body = @{
        action           = $action
        principalId      = $PrincipalId
        roleDefinitionId = $RoleDefinitionId
        directoryScopeId = '/'
        justification    = 'PIM report test'
        scheduleInfo     = @{
            startDateTime = (Get-Date).ToUniversalTime().ToString('o')
            expiration    = $(if ($Permanent) { @{ type = 'noExpiration' } } else { @{type = 'afterDuration'; duration = $duration } })
        }
    } | ConvertTo-Json -Depth 5
    try {
        Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/$Path" -Body $body -ContentType 'application/json' | Out-Null
        Add-PopulateStateChange -Type 'EntraRoleSchedule' -Key "$Path|$PrincipalId|$RoleDefinitionId|/" -Details @{
            requestPath      = $Path
            principalId      = $PrincipalId
            roleDefinitionId = $RoleDefinitionId
            directoryScopeId = '/'
        } | Out-Null
        if ($action -eq 'adminExtend') { "extended ($duration)" } else { "created ($(if ($Permanent) { 'permanent' } else { $duration }))" }
    } catch {
        "failed ($action): $(Get-GraphErrorText $_)"
    }
}
function New-GroupPimMembership {
    param([string]$GroupId, [string]$UserId)
    $action = 'adminAssign'
    try {
        $existing = @((Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$GroupId' and principalId eq '$UserId'").value) |
            Select-Object -First 1
        if ($existing) {
            $status = Get-ExistingStatus $existing
            if ($status) {
                Add-PopulateStateChange -Type 'PimGroupEligibilitySchedule' -Key "$GroupId|$UserId|member" -Details @{
                    groupId    = $GroupId
                    principalId = $UserId
                    accessId   = 'member'
                } | Out-Null
                return $status
            }
            $action = 'adminExtend'
        }
    } catch {
        Write-Host "  Existing eligibility lookup failed ($($_.Exception.Message)); submitting the request anyway." -ForegroundColor DarkYellow
    }
    $body = @{
        accessId      = 'member'
        action        = $action
        groupId       = $GroupId
        principalId   = $UserId
        justification = 'PIM report test'
        scheduleInfo  = @{
            startDateTime = (Get-Date).ToUniversalTime().ToString('o')
            expiration    = @{type = 'afterDuration'; duration = $EligibleDuration }
        }
    } | ConvertTo-Json -Depth 5
    try {
        Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests' -Body $body -ContentType 'application/json' | Out-Null
        Add-PopulateStateChange -Type 'PimGroupEligibilitySchedule' -Key "$GroupId|$UserId|member" -Details @{
            groupId    = $GroupId
            principalId = $UserId
            accessId   = 'member'
        } | Out-Null
        if ($action -eq 'adminExtend') { "extended ($EligibleDuration)" } else { "created ($EligibleDuration)" }
    } catch {
        if ($_.Exception.Message -match 'Forbidden|403') {
            'failed: forbidden - assign an allowed Entra PIM role (normally Privileged Role Administrator) and confirm PIM for Groups is licensed/enabled.'
        } else {
            "failed ($action): $($_.Exception.Message)"
        }
    }
}
# -- ACTIVE (time-bound) PIM group membership -- adminAssign against assignmentScheduleRequests with an expiration. This is what populates 'Active members (UPNs)'; a permanent member added with New-MgGroupMemberByRef does NOT, because the report ignores open-ended assignmentType 'Assigned' rows.
function New-GroupPimActiveMembership {
    param(
        [string]$GroupId,
        [string]$UserId,
        [string]$Duration = $ActiveDuration
    )
    $action = 'adminAssign'
    try {
        $existing = @((Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '$GroupId' and principalId eq '$UserId'").value | Where-Object {
                ([string]$_.assignmentType) -ine 'Assigned' -or $_.endDateTime
            }) | Select-Object -First 1
        if ($existing) {
            $status = Get-ExistingStatus $existing
            if ($status) {
                Add-PopulateStateChange -Type 'PimGroupActiveSchedule' -Key "$GroupId|$UserId|member" -Details @{
                    groupId     = $GroupId
                    principalId = $UserId
                    accessId    = 'member'
                } | Out-Null
                return $status
            }
            $action = 'adminExtend'
        }
    } catch {
        Write-Host "  Existing active-assignment lookup failed ($($_.Exception.Message)); submitting the request anyway." -ForegroundColor DarkYellow
    }
    $body = @{
        accessId      = 'member'
        action        = $action
        groupId       = $GroupId
        principalId   = $UserId
        justification = 'PIM report test - active membership'
        scheduleInfo  = @{
            startDateTime = (Get-Date).ToUniversalTime().ToString('o')
            expiration    = @{type = 'afterDuration'; duration = $Duration }
        }
    } | ConvertTo-Json -Depth 5
    try {
        Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' -Body $body -ContentType 'application/json' | Out-Null
        Add-PopulateStateChange -Type 'PimGroupActiveSchedule' -Key "$GroupId|$UserId|member" -Details @{
            groupId     = $GroupId
            principalId = $UserId
            accessId    = 'member'
        } | Out-Null
        if ($action -eq 'adminExtend') { "extended ($Duration)" } else { "created ($Duration)" }
    } catch {
        "failed ($action): $($_.Exception.Message)"
    }
}
# -- PIM policy rule PATCH -- Finds the policy bound to a scope, then rewrites one rule. Group scope uses roleDefinitionId 'member' (the 'owner' assignment is a different policy). Entra role scope uses scopeId '/' + scopeType 'DirectoryRole'.
function Get-PimPolicyId {
    param(
        [string]$ScopeId,
        [string]$ScopeType,
        [string]$RoleDefinitionId
    )
    foreach ($v in @('v1.0', 'beta')) {
        try {
            $r = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/$v/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '$ScopeId' and scopeType eq '$ScopeType'" -ErrorAction Stop
            $items = @($r.value)
            $m = @($items | Where-Object { ([string]$_.roleDefinitionId) -ieq $RoleDefinitionId })[0]
            if (!$m) { $m = @($items)[0] }
            if ($m) { return [string]$m.policyId }
        } catch {
            Write-Verbose "Policy assignment lookup ($v) failed: $($_.Exception.Message)"
        }
    }
    $null
}
function Set-PimPolicyRule {
    param(
        [string]$PolicyId,
        [string]$RuleId,
        [hashtable]$Body,
        [string]$TargetCaller = 'EndUser',
        [string]$TargetLevel = 'Assignment'
    )
    if (!$PolicyId) { return 'failed: policy not found' }
    $stateKey = "$PolicyId|$RuleId"
    if (-not (Get-PopulateStateChange -Type 'PimPolicyRule' -Key $stateKey)) {
        $originalRule = $null
        $snapshotError = ''
        foreach ($v in @('v1.0', 'beta')) {
            try {
                $originalRule = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/$v/policies/roleManagementPolicies/$PolicyId/rules/$RuleId" -ErrorAction Stop
                if ($originalRule) { break }
            } catch {
                $snapshotError = $_.Exception.Message
            }
        }
        if (-not $originalRule) { return "failed: could not snapshot policy rule before update ($snapshotError)" }
        Add-PopulateStateChange -Type 'PimPolicyRule' -Key $stateKey -Details @{
            policyId     = $PolicyId
            ruleId       = $RuleId
            originalRule = $originalRule
        } | Out-Null
    }
    $Body['id'] = $RuleId
    $Body['target'] = @{caller = $TargetCaller; operations = @('all'); level = $TargetLevel }
    foreach ($v in @('v1.0', 'beta')) {
        try {
            Invoke-MgGraphRequest -Method PATCH -Uri "https://graph.microsoft.com/$v/policies/roleManagementPolicies/$PolicyId/rules/$RuleId" -Body ($Body | ConvertTo-Json -Depth 8) -ContentType 'application/json' -ErrorAction Stop | Out-Null
            return "set ($v)"
        } catch {
            $err = "$($_.Exception.Message)$(if($_.ErrorDetails.Message){" $($_.ErrorDetails.Message)"})"
        }
    }
    "failed: $err"
}
# -- Azure PIM request -- checks for an existing schedule (same principal, role and exact scope) before submitting, so reruns report 'already exists' instead of an ARM duplicate error.
function Get-ArmHeaders {
    $tokenValue = (Get-AzAccessToken -ResourceUrl 'https://management.azure.com/').Token
    $token = if ($tokenValue -is [securestring]) {
        [System.Net.NetworkCredential]::new('', $tokenValue).Password
    } else { [string]$tokenValue }
    @{Authorization = "Bearer $token" }
}
function New-AzPimRequest {
    param([string]$Kind, [string]$Scope, [string]$PrincipalId, [string]$RoleDefinitionId)
    $headers = Get-ArmHeaders
    $subScope = ($Scope -split '/resourceGroups/')[0]
    $roleDefPath = if ($RoleDefinitionId -like '/*') { $RoleDefinitionId } else {
        "$subScope/providers/Microsoft.Authorization/roleDefinitions/$RoleDefinitionId"
    }
    $roleGuid = ($roleDefPath -split '/')[-1]
    $scheduleType = if ($Kind -eq 'roleEligibilityScheduleRequests') { 'roleEligibilitySchedules' } else { 'roleAssignmentSchedules' }
    $duration = if ($Kind -eq 'roleEligibilityScheduleRequests') { $EligibleDuration } else { $ActiveDuration }
    $requestType = 'AdminAssign'
    try {
        $existing = @((Invoke-RestMethod -Method GET -Uri "https://management.azure.com$Scope/providers/Microsoft.Authorization/${scheduleType}?api-version=2020-10-01&`$filter=principalId eq '$PrincipalId'" -Headers $headers -ErrorAction Stop).value | Where-Object {
                ([string]$_.properties.scope) -ieq $Scope -and ([string]$_.properties.roleDefinitionId) -like "*/$roleGuid"
            }) | Select-Object -First 1
        if ($existing) {
            $status = Get-ExistingStatus $existing
                if ($status) {
                    Add-PopulateStateChange -Type 'AzurePimSchedule' -Key "$scheduleType|$Scope|$PrincipalId|$roleGuid" -Details @{
                        kind             = $scheduleType
                        scope            = $Scope
                        principalId      = $PrincipalId
                        roleDefinitionId = $roleDefPath
                    } | Out-Null
                    return $status
                }
            $requestType = 'AdminExtend'
        }
    } catch {
        Write-Host "  Existing $scheduleType lookup failed ($($_.Exception.Message)); submitting the request anyway." -ForegroundColor DarkYellow
    }
    $body = @{
        properties = @{
            principalId      = $PrincipalId
            roleDefinitionId = $roleDefPath
            requestType      = $requestType
            justification    = 'PIM report test'
            scheduleInfo     = @{
                startDateTime = (Get-Date).ToUniversalTime().ToString('o')
                expiration    = @{type = 'AfterDuration'; duration = $duration }
            }
        }
    } | ConvertTo-Json -Depth 6
    try {
        Invoke-RestMethod -Method PUT -Uri "https://management.azure.com$Scope/providers/Microsoft.Authorization/$Kind/$([guid]::NewGuid())?api-version=2020-10-01" -Headers $headers -ContentType 'application/json' -Body $body | Out-Null
        Add-PopulateStateChange -Type 'AzurePimSchedule' -Key "$scheduleType|$Scope|$PrincipalId|$roleGuid" -Details @{
            kind             = $scheduleType
            scope            = $Scope
            principalId      = $PrincipalId
            roleDefinitionId = $roleDefPath
        } | Out-Null
        if ($requestType -eq 'AdminExtend') { "extended ($duration)" } else { "created ($duration)" }
    } catch {
        $detail = if ($_.ErrorDetails.Message) { " $($_.ErrorDetails.Message)" } else { '' }
        "failed ($requestType): $($_.Exception.Message)$detail"
    }
}
function New-AzPermanentAssignment {
    param(
        [string]$Scope,
        [string]$GroupId,
        [string]$RoleName = 'Reader'
    )
    try {
        New-AzRoleAssignment -ObjectId $GroupId -RoleDefinitionName $RoleName -Scope $Scope -ErrorAction Stop | Out-Null
            Add-PopulateStateChange -Type 'AzureRoleAssignment' -Key "$GroupId|$Scope|$RoleName" -Details @{
                principalId = $GroupId
                scope       = $Scope
                roleName    = $RoleName
            } | Out-Null
        'created'
    } catch {
            if ($_.Exception.Message -match 'already exists') {
                Add-PopulateStateChange -Type 'AzureRoleAssignment' -Key "$GroupId|$Scope|$RoleName" -Details @{
                    principalId = $GroupId
                    scope       = $Scope
                    roleName    = $RoleName
                } | Out-Null
                'already exists'
            } else { "failed: $($_.Exception.Message)" }
    }
}
# -- Cleanup (-Cleanup, -RemoveObsolete) -- Objects are matched by the exact names populate uses.
function Find-GroupsByExactName {
    param([string[]]$Names)
    foreach ($name in $Names) {
        $filter = [uri]::EscapeDataString("displayName eq '$($name -replace "'", "''")'")
        @(Get-GraphItems "groups?`$filter=$filter&`$select=id,displayName") | Where-Object { [string]$_.displayName -ceq $name }
    }
}
# Deleting an object that a Conditional Access policy or an access package references leaves a dangling reference (Maester MT.1038, MT.1066, MT.1107).
function Get-CleanupBlockers {
    param(
        [Parameter(Mandatory)][System.Collections.Generic.HashSet[string]]$Ids,
        [string[]]$IgnorePolicyIds = @()
    )
    foreach ($policy in @(Get-GraphItems 'identity/conditionalAccess/policies')) {
        if ($IgnorePolicyIds -contains [string]$policy.id) { continue }
        $users = $policy.conditions.PSObject.Properties['users']?.Value
        if (-not $users) { continue }
        $refs = @('includeUsers', 'excludeUsers', 'includeGroups', 'excludeGroups' | ForEach-Object { $users.PSObject.Properties[$_]?.Value } | ForEach-Object { $_ } | Where-Object { $_ -and $Ids.Contains([string]$_) })
        if ($refs.Count) { "Conditional Access policy '$($policy.displayName)' references $($refs.Count) test object(s)." }
    }
    foreach ($catalog in @(Get-GraphItems 'identityGovernance/entitlementManagement/catalogs?$select=id,displayName')) {
        foreach ($resource in @(Get-GraphItems "identityGovernance/entitlementManagement/catalogs/$($catalog.id)/resources?`$select=displayName,originId")) {
            if ($Ids.Contains([string]$resource.originId)) {
                "Entitlement management catalog '$($catalog.displayName)' contains '$($resource.displayName)': remove the access package that uses it, then the catalog resource."
            }
        }
    }
}
$script:roleNameCache = @{}
function Get-RoleName {
    param([string]$RoleDefinitionId)
    if (-not $script:roleNameCache.ContainsKey($RoleDefinitionId)) {
        $script:roleNameCache[$RoleDefinitionId] = try {
            [string](Invoke-Graph -Path "roleManagement/directory/roleDefinitions/${RoleDefinitionId}?`$select=displayName").displayName
        } catch { $RoleDefinitionId }
    }
    $script:roleNameCache[$RoleDefinitionId]
}
# Direct Entra role schedules (active and eligible) of the test principals.
function Get-EntraCleanupItems {
    param([Parameter(Mandatory)][hashtable]$Principals)
    foreach ($id in @($Principals.Keys)) {
        foreach ($kind in 'roleAssignmentSchedules', 'roleEligibilitySchedules') {
            foreach ($s in @(Get-GraphItems "roleManagement/directory/${kind}?`$filter=principalId eq '$id'")) {
                if ($s.PSObject.Properties['memberType'] -and [string]$s.memberType -ine 'Direct') { continue }
                [PSCustomObject]@{
                    Request          = $(if ($kind -eq 'roleAssignmentSchedules') { 'roleAssignmentScheduleRequests' } else { 'roleEligibilityScheduleRequests' })
                    PrincipalId      = $id
                    RoleDefinitionId = [string]$s.roleDefinitionId
                    DirectoryScopeId = [string]$s.directoryScopeId
                    Label            = "$(Get-RoleName ([string]$s.roleDefinitionId)) ($(if ($kind -eq 'roleAssignmentSchedules') { 'active' } else { 'eligible' })) for $($Principals[$id])"
                }
            }
        }
    }
}
$script:azureRoleNameCache = @{}
function Get-AzureRoleName {
    param([string]$RoleDefinitionId)
    $guid = ($RoleDefinitionId -split '/')[-1]
    if (-not $script:azureRoleNameCache.ContainsKey($guid)) {
        $script:azureRoleNameCache[$guid] = try { [string](Get-AzRoleDefinition -Id $guid -ErrorAction Stop).Name } catch { $guid }
    }
    $script:azureRoleNameCache[$guid]
}
# Azure PIM schedules and role assignments of the test principals, read at the subscription (which includes its resource groups) and at
# every management group. A time-bound active PIM assignment also appears as a role assignment; it is removed with its schedule.
function Get-AzureCleanupItems {
    param(
        [Parameter(Mandatory)][hashtable]$Principals,
        [Parameter(Mandatory)][string[]]$Scopes
    )
    $headers = Get-ArmHeaders
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $pimActive = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $labels = @{ roleEligibilitySchedules = 'PIM eligible'; roleAssignmentSchedules = 'PIM active'; roleAssignments = 'permanent' }
    foreach ($kind in 'roleEligibilitySchedules', 'roleAssignmentSchedules', 'roleAssignments') {
        foreach ($scope in $Scopes) {
            $uri = "https://management.azure.com$scope/providers/Microsoft.Authorization/${kind}?api-version=$(if ($kind -eq 'roleAssignments') { '2022-04-01' } else { '2020-10-01' })"
            while ($uri) {
                $r = Invoke-RestMethod -Method GET -Uri $uri -Headers $headers -ErrorAction Stop
                foreach ($item in @($r.value)) {
                    $p = $item.properties
                    $principalId = [string]$p.principalId
                    if (-not $Principals.ContainsKey($principalId) -or -not $seen.Add([string]$item.id)) { continue }
                    $key = "$principalId|$(([string]$p.roleDefinitionId -split '/')[-1])|$([string]$p.scope)"
                    if ($kind -eq 'roleAssignmentSchedules') {
                        if (-not $p.PSObject.Properties['endDateTime']?.Value) { continue }
                        $null = $pimActive.Add($key)
                    }
                    if ($kind -eq 'roleAssignments' -and $pimActive.Contains($key)) { continue }
                    [PSCustomObject]@{
                        Kind             = $kind
                        Id               = [string]$item.id
                        Scope            = [string]$p.scope
                        PrincipalId      = $principalId
                        RoleDefinitionId = [string]$p.roleDefinitionId
                        Label            = "$(Get-AzureRoleName ([string]$p.roleDefinitionId)) @ $([string]$p.scope) ($($labels[$kind])) for $($Principals[$principalId])"
                    }
                }
                $uri = $r.PSObject.Properties['nextLink']?.Value
            }
        }
    }
}
function Remove-AzureCleanupItem {
    param([Parameter(Mandatory)]$Item)
    try {
        $headers = Get-ArmHeaders
        if ($Item.Kind -eq 'roleAssignments') {
            $null = Invoke-RestMethod -Method DELETE -Uri "https://management.azure.com$($Item.Id)?api-version=2022-04-01" -Headers $headers -ErrorAction Stop
            return 'deleted'
        }
        $request = if ($Item.Kind -eq 'roleEligibilitySchedules') { 'roleEligibilityScheduleRequests' } else { 'roleAssignmentScheduleRequests' }
        $body = @{
            properties = @{
                principalId      = $Item.PrincipalId
                roleDefinitionId = $Item.RoleDefinitionId
                requestType      = 'AdminRemove'
                justification    = 'PIM report test cleanup'
            }
        } | ConvertTo-Json -Depth 4
        $null = Invoke-RestMethod -Method PUT -Uri "https://management.azure.com$($Item.Scope)/providers/Microsoft.Authorization/$request/$([guid]::NewGuid())?api-version=2020-10-01" -Headers $headers -ContentType 'application/json' -Body $body -ErrorAction Stop
        'removed'
    } catch {
        "failed: $($_.Exception.Message)$(if ($_.ErrorDetails -and $_.ErrorDetails.Message) { " $($_.ErrorDetails.Message)" })"
    }
}
function Remove-EntraCleanupItem {
    param([Parameter(Mandatory)]$Item)
    try {
        $null = Invoke-Graph -Method POST -Path "roleManagement/directory/$($Item.Request)" -Body @{
            action           = 'adminRemove'
            principalId      = $Item.PrincipalId
            roleDefinitionId = $Item.RoleDefinitionId
            directoryScopeId = $Item.DirectoryScopeId
            justification    = 'PIM report test cleanup'
        }
        'removed'
    } catch {
        "failed: $(Get-GraphErrorText $_)"
    }
}
function Remove-DirectoryObject {
    param([Parameter(Mandatory)][string]$Path)
    try {
        $null = Invoke-Graph -Method DELETE -Path $Path
        'deleted'
    } catch {
        $m = Get-GraphErrorText $_
        if ($m -match 'Request_ResourceNotFound') { 'already absent' } else { "failed: $m" }
    }
}
function Undo-PopulateStateChange {
    param([Parameter(Mandatory)]$Change)
    $details = $Change.details
    try {
        switch ($Change.type) {
            'GraphObject' {
                return Remove-DirectoryObject -Path "$($details.collection)/$($details.id)"
            }
            { $_ -in @('GroupMemberAdded', 'GroupMemberRemoved', 'GroupOwnerAdded', 'GroupOwnerRemoved') } {
                $relationship = if ($Change.type -like '*Owner*') { 'owners' } else { 'members' }
                $targetId = if ($relationship -eq 'owners') { $details.ownerId } else { $details.memberId }
                if ($Change.type -in @('GroupMemberAdded', 'GroupOwnerAdded')) {
                    try {
                        $null = Invoke-Graph -Method DELETE -Path "groups/$($details.groupId)/$relationship/$targetId/`$ref"
                        return 'removed'
                    } catch {
                        $message = Get-GraphErrorText $_
                        if ($message -match 'Request_ResourceNotFound|does not exist') { return 'already absent' }
                        return "failed: $message"
                    }
                }
                try {
                    $null = Invoke-Graph -Method POST -Path "groups/$($details.groupId)/$relationship/`$ref" -Body @{
                        '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$targetId"
                    }
                    return 'restored'
                } catch {
                    $message = Get-GraphErrorText $_
                    if ($message -match 'already exist|added object references already exist') { return 'already restored' }
                    return "failed: $message"
                }
            }
            'UserAccountEnabled' {
                try {
                    $null = Invoke-Graph -Method PATCH -Path "users/$($details.userId)" -Body @{ accountEnabled = [bool]$details.before }
                    return 'restored'
                } catch {
                    $message = Get-GraphErrorText $_
                    if ($message -match 'Request_ResourceNotFound') { return 'already absent' }
                    return "failed: $message"
                }
            }
            'EntraRoleSchedule' {
                $collection = if ($details.requestPath -eq 'roleAssignmentScheduleRequests') { 'roleAssignmentSchedules' } else { 'roleEligibilitySchedules' }
                $filter = [uri]::EscapeDataString("principalId eq '$($details.principalId)' and roleDefinitionId eq '$($details.roleDefinitionId)'")
                $schedules = @(Get-GraphItems "roleManagement/directory/${collection}?`$filter=$filter" | Where-Object {
                        ([string]$_.directoryScopeId) -eq [string]$details.directoryScopeId
                    })
                if (-not $schedules.Count) { return 'already absent' }
                return Remove-EntraCleanupItem ([PSCustomObject]@{
                        Request          = $details.requestPath
                        PrincipalId      = $details.principalId
                        RoleDefinitionId = $details.roleDefinitionId
                        DirectoryScopeId = $details.directoryScopeId
                    })
            }
            { $_ -in @('PimGroupEligibilitySchedule', 'PimGroupActiveSchedule') } {
                $collection = if ($Change.type -eq 'PimGroupEligibilitySchedule') { 'eligibilitySchedules' } else { 'assignmentScheduleInstances' }
                $request = if ($Change.type -eq 'PimGroupEligibilitySchedule') { 'eligibilityScheduleRequests' } else { 'assignmentScheduleRequests' }
                $scheduleUri = "https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/${collection}?`$filter=groupId eq '$($details.groupId)' and principalId eq '$($details.principalId)'"
                $schedules = @((Invoke-MgGraphRequest -Method GET -Uri $scheduleUri -ErrorAction Stop).value | Where-Object { $_ })
                if (-not $schedules.Count) { return 'already absent' }
                $body = @{
                    accessId      = [string]$details.accessId
                    action        = 'adminRemove'
                    groupId       = [string]$details.groupId
                    principalId   = [string]$details.principalId
                    justification = 'PIM report test cleanup'
                } | ConvertTo-Json -Depth 5
                Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/identityGovernance/privilegedAccess/group/$request" -Body $body -ContentType 'application/json' -ErrorAction Stop | Out-Null
                return 'removed'
            }
            'PimPolicyRule' {
                $originalRule = $details.originalRule
                $body = @{}
                foreach ($key in $originalRule.Keys) {
                    if ($key -ne '@odata.context') { $body[$key] = $originalRule[$key] }
                }
                $lastError = ''
                foreach ($version in @('v1.0', 'beta')) {
                    try {
                        Invoke-MgGraphRequest -Method PATCH -Uri "https://graph.microsoft.com/$version/policies/roleManagementPolicies/$($details.policyId)/rules/$($details.ruleId)" -Body ($body | ConvertTo-Json -Depth 12) -ContentType 'application/json' -ErrorAction Stop | Out-Null
                        return 'restored'
                    } catch {
                        $lastError = Get-GraphErrorText $_
                    }
                }
                return "failed: $lastError"
            }
            'AzureRoleAssignment' {
                $assignments = @(Get-AzRoleAssignment -ObjectId $details.principalId -RoleDefinitionName $details.roleName -Scope $details.scope -ErrorAction Stop)
                if (-not $assignments.Count) { return 'already absent' }
                Remove-AzRoleAssignment -ObjectId $details.principalId -RoleDefinitionName $details.roleName -Scope $details.scope -Confirm:$false -ErrorAction Stop | Out-Null
                return 'removed'
            }
            'AzurePimSchedule' {
                $principals = @{ ([string]$details.principalId) = 'state-tracked test principal' }
                $items = @(Get-AzureCleanupItems -Principals $principals -Scopes @([string]$details.scope) | Where-Object {
                        $_.Kind -eq $details.kind -and $_.RoleDefinitionId -eq $details.roleDefinitionId
                    })
                if (-not $items.Count) { return 'already absent' }
                return Remove-AzureCleanupItem $items[0]
            }
            'AzureResourceGroup' {
                $resourceGroup = Get-AzResourceGroup -Name $details.name -ErrorAction SilentlyContinue
                if (-not $resourceGroup) { return 'already absent' }
                $resources = @(Get-AzResource -ResourceGroupName $details.name -ErrorAction Stop)
                if ($resources.Count) { return "failed: resource group contains $($resources.Count) resource(s)" }
                Remove-AzResourceGroup -Name $details.name -Force -Confirm:$false -ErrorAction Stop | Out-Null
                return 'deleted'
            }
            'ConditionalAccessPolicy' {
                try {
                    $null = Invoke-Graph -Method DELETE -Path "identity/conditionalAccess/policies/$($details.id)" -Version ([string]$details.version)
                    return 'deleted'
                } catch {
                    $message = Get-GraphErrorText $_
                    if ($message -match 'Request_ResourceNotFound|NotFound|does not exist') { return 'already absent' }
                    return "failed: $message"
                }
            }
            'NamedLocation' {
                try {
                    $null = Invoke-Graph -Method DELETE -Path "identity/conditionalAccess/namedLocations/$($details.id)"
                    return 'deleted'
                } catch {
                    $message = Get-GraphErrorText $_
                    if ($message -match 'Request_ResourceNotFound|NotFound|does not exist') { return 'already absent' }
                    return "failed: $message"
                }
            }
            'DirectorySetting' {
                try {
                    if ($details.created) {
                        $null = Invoke-Graph -Method DELETE -Path "settings/$($details.id)" -Version 'beta'
                        return 'deleted'
                    }
                    $null = Invoke-Graph -Method PATCH -Path "settings/$($details.id)" -Version 'beta' -Body @{ values = @($details.before) }
                    return 'restored'
                } catch {
                    $message = Get-GraphErrorText $_
                    if ($details.created -and $message -match 'Request_ResourceNotFound|NotFound|does not exist') { return 'already absent' }
                    return "failed: $message"
                }
            }
            'AuthenticationMethodConfiguration' {
                try {
                    $null = Invoke-Graph -Method PATCH -Path "policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$($Change.key)" -Body $details.restoreBody
                    return 'restored'
                } catch {
                    return "failed: $(Get-GraphErrorText $_)"
                }
            }
            'AuthenticationMethodsPolicy' {
                try {
                    $null = Invoke-Graph -Method PATCH -Path 'policies/authenticationMethodsPolicy' -Body $details.restoreBody -Version 'beta'
                    return 'restored'
                } catch {
                    return "failed: $(Get-GraphErrorText $_)"
                }
            }
            default { return "failed: unsupported state change type '$($Change.type)'" }
        }
    } catch {
        "failed: $($_.Exception.Message)"
    }
}
Assert-GraphReady
$organization = @(Get-GraphItems 'organization?$select=id,displayName') | Select-Object -First 1
if (-not $organization -or [string]::IsNullOrWhiteSpace([string]$organization.displayName)) {
    throw 'Could not identify the connected tenant by its organization name; refusing to make changes.'
}
$domain = @(Get-GraphItems 'domains?$select=id,isDefault' | Where-Object { $_.isDefault })[0].id
if (-not $domain) {
    throw 'Could not identify the connected tenant default domain; refusing to make changes.'
}
$tenantId = [string]$organization.id
Write-Host "`nConnected tenancy: $($organization.displayName) ($domain; tenant $tenantId)" -ForegroundColor Cyan
if ($StartupState -and $StartupState.tenantId -ne $tenantId) {
    throw "The state file belongs to tenant '$($StartupState.tenantId)', not the connected tenant '$tenantId'."
}
if (-not $CleanupMode) {
    $userFilter = [uri]::EscapeDataString('accountEnabled eq true')
    $userCountResponse = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/users?`$filter=$userFilter&`$count=true&`$top=1&`$select=id" -Headers @{ ConsistencyLevel = 'eventual' } -OutputType PSObject -ErrorAction Stop
    $userCountProperty = $userCountResponse.PSObject.Properties['@odata.count']
    if ($null -eq $userCountProperty) {
        throw 'Microsoft Graph did not return the enabled-user count; refusing setup because the test-tenant size guard could not be verified.'
    }
    $enabledUserCount = [int]$userCountProperty.Value
    Write-Host "Enabled tenant users: $enabledUserCount (setup limit: $TenantUserLimit)" -ForegroundColor DarkGray
    if ($enabledUserCount -gt $TenantUserLimit -and -not $AllowLargeTenant) {
        throw "The connected tenant has $enabledUserCount enabled users, above the $TenantUserLimit-user setup limit. Recheck that this is a dedicated test tenant, then pass -AllowLargeTenant to continue."
    }
}
if ($WhatIfPreference) {
    Write-Host 'WhatIf is set; no tenant changes will be made.' -ForegroundColor DarkGray
    $confirmation = Read-Host 'Use only in a demo tenancy. Press Y to continue'
} else {
    $confirmation = Read-Host 'This script makes changes to the connected tenant. Use only in a demo tenancy. Press Y to continue'
}
if ($confirmation -notmatch '^(?i)y$') {
    Write-Host 'Cancelled; no tenant changes were made.' -ForegroundColor Yellow
    return
}
if ($ApplyCisBaseline -and -not $CleanupMode) {
    if (-not $ExcludeUpn) { throw '-ExcludeUpn is required with -ApplyCisBaseline: that admin account is excluded from every CIS Conditional Access policy (CIS 5.3.x).' }
    $script:CisExcludedUser = Get-UserByUpn $ExcludeUpn
    if (-not $script:CisExcludedUser) { throw "The -ExcludeUpn account '$ExcludeUpn' was not found in the connected tenant; refusing to make changes." }
}
if ($Cleanup) {
    $script:PopulateState = $StartupState
} else {
    Initialize-PopulateState -TenantId $tenantId -TenantName $organization.displayName -DefaultDomain $domain -Prefix $Prefix -SubscriptionId $SubscriptionId -ExistingState $StartupState
}
$ResolvedGuestUpn = ''
if ($RunAzure) {
    Import-Module -Name $AzureModules  # imported AFTER Graph so Graph's Microsoft.Identity* assemblies are already resolved
    Update-AzConfig -DisplayBreakingChangeWarning $false -Scope Process -WarningAction SilentlyContinue -WhatIf:$false | Out-Null  # silence Az upcoming-breaking-change noise, this session only
} else {
    Write-Host 'Azure modules and Azure RBAC/PIM test cases skipped because -SubscriptionId was not supplied.' -ForegroundColor DarkGray
}
$disabledUpn = "pimreporttestdisabled@$domain"
$serviceUpn = "svcpimreporttest@$domain"
if ($Cleanup) {
    $pendingChanges = @($script:PopulateState.changes | Where-Object { $_.status -eq 'applied' })
    if (-not $pendingChanges.Count) {
        if (-not $WhatIfPreference) { Complete-PopulateState }
        Write-Host 'No pending populate-state changes to clean up.' -ForegroundColor Green
        return
    }
    $managedGraphObjects = @($pendingChanges | Where-Object { $_.type -eq 'GraphObject' })
    $managedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($change in $managedGraphObjects) { $null = $managedIds.Add([string]$change.details.id) }
    if ($managedIds.Count) {
        # Conditional Access policies recorded by this script are reverted before their groups, so they are not blockers.
        $cisPolicyIds = @($pendingChanges | Where-Object { $_.type -eq 'ConditionalAccessPolicy' } | ForEach-Object { [string]$_.key })
        $blockers = @(Get-CleanupBlockers -Ids $managedIds -IgnorePolicyIds $cisPolicyIds)
        if ($blockers.Count) {
            $blockers | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
            throw "Cleanup stopped before any change: $($blockers.Count) reference(s) listed above must be removed first."
        }
    }
    if ($RunAzure) {
        Connect-AzAccount -Tenant $tenantId -Subscription $SubscriptionId -ErrorAction Stop | Out-Null
        Set-AzContext -Subscription $SubscriptionId -ErrorAction Stop | Out-Null
        foreach ($change in @($pendingChanges | Where-Object { $_.type -eq 'AzureResourceGroup' })) {
            $resourceGroup = Get-AzResourceGroup -Name $change.details.name -ErrorAction SilentlyContinue
            if ($resourceGroup) {
                $resources = @(Get-AzResource -ResourceGroupName $change.details.name -ErrorAction Stop)
                if ($resources.Count) {
                    throw "Cleanup stopped before any change: resource group '$($change.details.name)' contains $($resources.Count) resource(s)."
                }
            }
        }
    }
    $cleanupOrder = @($pendingChanges)
    [array]::Reverse($cleanupOrder)
    Write-Host "Cleanup plan from '$PopulateStatePath' (tenant $tenantId):" -ForegroundColor Cyan
    foreach ($change in $cleanupOrder) { Write-Host "  - $($change.type): $($change.key)" }
    if ($RunAzure) { Write-Host "Azure subscription from state: $SubscriptionId" -ForegroundColor DarkGray }
    if ($Force) { $ConfirmPreference = 'None' }
    if (-not $PSCmdlet.ShouldProcess("$($cleanupOrder.Count) state change(s) in tenant $tenantId", 'Revert')) {
        Write-Host 'Nothing was changed.' -ForegroundColor Green
        return
    }
    $script:PopulateState.changes = @($pendingChanges)
    $script:PopulateState.status = 'cleaning'
    Save-PopulateState
    $script:CleanupInProgress = $true
    $cleanupFailed = $false
    try {
        foreach ($change in $cleanupOrder) {
            $result = Undo-PopulateStateChange $change
            if ($result -like 'failed*') {
                Write-Status "$($change.type) $($change.key): $result"
                $cleanupFailed = $true
                break
            }
            Remove-PopulateStateChange -Id $change.id
            Write-Status "$($change.type) $($change.key): $result"
        }
    } finally {
        $script:CleanupInProgress = $false
    }
    if ($cleanupFailed) {
        $script:PopulateState.status = 'cleanupFailed'
        Save-PopulateState
        Write-Host 'Cleanup stopped at the first failed reversal. Rerun -Cleanup after resolving it; completed reversals are recorded.' -ForegroundColor Yellow
        exit 1
    }
    Complete-PopulateState
    Write-Host 'All recorded populate changes were reverted.' -ForegroundColor Green
    return
}
# Lists everything first and asks once; -WhatIf stops after the list. Read-only Az cmdlets that honour -WhatIf are called with -WhatIf:$false.
if ($CleanupMode) {
    Write-Host "`nCleanup$(if ($WhatIfPreference) { ' (-WhatIf: nothing will be changed)' })" -ForegroundColor Cyan
    $groups = @(Find-GroupsByExactName (@(if ($Cleanup) { @($GroupNames.Values) + $DynamicGroupName }) + @(if ($RemoveObsolete) { $ObsoleteGroupNames })))
    $users = @(if ($Cleanup) {
            @(1..3 | ForEach-Object { "pimreporttest$_@$domain" }) + $disabledUpn + $serviceUpn | ForEach-Object { Get-UserByUpn $_ } | Where-Object { $_ }
        })
    $principals = @{}
    foreach ($g in $groups) { $principals[[string]$g.id] = "group '$($g.displayName)'" }
    foreach ($u in $users) { $principals[[string]$u.id] = "user $($u.userPrincipalName)" }
    $blockers = [System.Collections.Generic.List[string]]::new()
    if ($principals.Count) {
        foreach ($b in @(Get-CleanupBlockers -Ids ([System.Collections.Generic.HashSet[string]]::new([string[]]@($principals.Keys), [System.StringComparer]::OrdinalIgnoreCase)))) { $blockers.Add($b) }
    }
    $azureItems = @()
    $rg = $null
    if (-not $RunAzure) { Write-Host 'Azure cleanup skipped because -SubscriptionId was not supplied.' -ForegroundColor DarkGray }
    if ($Cleanup -and $RunAzure) {
        Connect-AzAccount -Tenant (Get-MgContext).TenantId -Subscription $SubscriptionId -WhatIf:$false -ErrorAction Stop | Out-Null
        $scopes = @("/subscriptions/$SubscriptionId") + @(Get-AzManagementGroup -WhatIf:$false -ErrorAction SilentlyContinue | ForEach-Object { "/providers/Microsoft.Management/managementGroups/$($_.Name)" })
        $azureItems = @(if ($principals.Count) { Get-AzureCleanupItems -Principals $principals -Scopes $scopes })
        $rg = Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction SilentlyContinue
        if ($rg) {
            $resources = @(Get-AzResource -ResourceGroupName $ResourceGroupName -ErrorAction Stop)
            if ($resources.Count) { $blockers.Add("Resource group '$ResourceGroupName' contains resources that populate did not create: $(@($resources | ForEach-Object { $_.Name }) -join ', ').") }
        }
    }
    if ($blockers.Count) {
        $blockers | ForEach-Object { Write-Host "  - $_" -ForegroundColor Yellow }
        throw "Cleanup stopped before any change: $($blockers.Count) reference(s) listed above must be removed first."
    }
    $entraItems = @(Get-EntraCleanupItems -Principals $principals)
    $azurePim = @($azureItems | Where-Object { $_.Kind -ne 'roleAssignments' })
    $azureAssignments = @($azureItems | Where-Object { $_.Kind -eq 'roleAssignments' })
    Write-Host "Cleanup plan (tenant $((Get-MgContext).TenantId)), in this order:" -ForegroundColor Cyan
    foreach ($section in @(
            @('1. Azure PIM schedules to remove (AdminRemove)', @($azurePim | ForEach-Object { $_.Label })),
            @('2. Azure role assignments to delete', @($azureAssignments | ForEach-Object { $_.Label })),
            @('3. Resource group to delete', @(if ($rg) { "$ResourceGroupName (no resources)" })),
            @('4. Entra role schedules to remove (adminRemove)', @($entraItems | ForEach-Object { $_.Label })),
            @('5. Groups to delete (security groups cannot be restored)', @($groups | ForEach-Object { "$($_.displayName) ($($_.id))" })),
            @('6. Users to delete (restorable from Deleted users for 30 days)', @($users | ForEach-Object { $_.userPrincipalName }))
        )) {
        Write-Host "  $($section[0]): $(@($section[1]).Count)"
        foreach ($line in $section[1]) { Write-Host "    - $line" }
    }
    if ($Cleanup) {
        Write-Host "  Not changed: role policies. Populate set these on the tenant-wide '$Tier0TestRole' policy; review them in Entra admin center > Identity Governance > Privileged Identity Management > Microsoft Entra roles > Settings:" -ForegroundColor Yellow
        @(
            "maximum activation $RoleMaxActivation"
            'MFA, justification and ticketing required on activation'
            'eligible and active assignments by administrators expire (maximum P180D)'
            'approval required, by the account that ran populate'
        ) | ForEach-Object { Write-Host "    - $_" -ForegroundColor Yellow }
    }
    $total = $azureItems.Count + [int][bool]$rg + $entraItems.Count + $groups.Count + $users.Count
    if (-not $total) {
        Write-Host 'Nothing to clean up.' -ForegroundColor Green
        return
    }
    if ($Force) { $ConfirmPreference = 'None' }
    if (-not $PSCmdlet.ShouldProcess("$total item(s) listed above in tenant $((Get-MgContext).TenantId)", 'Delete')) {
        Write-Host 'Nothing was changed.' -ForegroundColor Green
        return
    }
    foreach ($item in $azurePim) { Write-Status "Azure PIM $($item.Label): $(Remove-AzureCleanupItem $item)" }
    foreach ($item in $azureAssignments) { Write-Status "Azure role assignment $($item.Label): $(Remove-AzureCleanupItem $item)" }
    if ($rg) {
        $rgStatus = try {
            $null = Remove-AzResourceGroup -Name $ResourceGroupName -Force -Confirm:$false -ErrorAction Stop
            'deleted'
        } catch { "failed: $($_.Exception.Message)" }
        Write-Status "Resource group ${ResourceGroupName}: $rgStatus"
    }
    foreach ($item in $entraItems) { Write-Status "Entra role $($item.Label): $(Remove-EntraCleanupItem $item)" }
    foreach ($g in $groups) { Write-Status "Group '$($g.displayName)': $(Remove-DirectoryObject "groups/$($g.id)")" }
    foreach ($u in $users) { Write-Status "User $($u.userPrincipalName): $(Remove-DirectoryObject "users/$($u.id)")" }
    $failedSteps = @($script:stepMessages | Where-Object { ($_ -split ': ', 2)[-1] -like 'failed*' })
    Write-Host "`nCleanup finished: $($script:stepMessages.Count - $failedSteps.Count) of $($script:stepMessages.Count) step(s) succeeded." -ForegroundColor $(if ($failedSteps.Count) { 'Yellow' } else { 'Green' })
    foreach ($f in $failedSteps) { Write-Host "  - $f" -ForegroundColor Yellow }
    if ($failedSteps.Count) { exit 1 }
    return
}
# -- Users -- 3 round-robin members plus a DISABLED admin (tests the 'Account Enabled' column and the inactive-admins split).
$testUsers = 1..3 | ForEach-Object {
    $upn = "pimreporttest$_@$domain"
    $user = Get-UserByUpn $upn
    if (!$user) {
        $user = Invoke-Graph -Method POST -Path 'users' -Body @{
            accountEnabled    = $true
            displayName       = "PIM Report Test $_"
            mailNickname      = "pimreporttest$_"
            userPrincipalName = $upn
            passwordProfile   = @{ forceChangePasswordNextSignIn = $true; password = [guid]::NewGuid().ToString('N') + 'aA!' }
        }
    }
    Register-PopulateGraphObject -Collection 'users' -Object $user -Adopted | Out-Null
    $user
}
$disabledUser = Get-UserByUpn $disabledUpn
if (!$disabledUser) {
    $disabledUser = Invoke-Graph -Method POST -Path 'users' -Body @{
        accountEnabled    = $false
        displayName       = 'PIM Report Test Disabled'
        mailNickname      = 'pimreporttestdisabled'
        userPrincipalName = $disabledUpn
        passwordProfile   = @{ forceChangePasswordNextSignIn = $true; password = [guid]::NewGuid().ToString('N') + 'aA!' }
    }
} else {
    $null = Invoke-Graph -Method PATCH -Path "users/$($disabledUser.id)" -Body @{ accountEnabled = $false }
}
Write-Host "Disabled test account: $disabledUpn" -ForegroundColor DarkGray
# Service account: the report runs with -ServiceAccountPrefix 'svc', which keeps the account but hides its direct-assignment findings.
$serviceUser = Get-UserByUpn $serviceUpn
if (!$serviceUser) {
    $serviceUser = Invoke-Graph -Method POST -Path 'users' -Body @{
        accountEnabled    = $true
        displayName       = 'PIM Report Test Service Account'
        mailNickname      = 'svcpimreporttest'
        userPrincipalName = $serviceUpn
        passwordProfile   = @{ forceChangePasswordNextSignIn = $true; password = [guid]::NewGuid().ToString('N') + 'aA!' }
    }
}
$otherServiceAccounts = @(Get-GraphItems "users?`$filter=$([uri]::EscapeDataString("startsWith(userPrincipalName,'svc')"))&`$select=userPrincipalName" | Where-Object { $_.userPrincipalName -ne $serviceUpn } | ForEach-Object { $_.userPrincipalName })
if ($otherServiceAccounts.Count) {
    Write-Host "-ServiceAccountPrefix 'svc' in the report command also hides direct-assignment findings for: $($otherServiceAccounts -join ', ')" -ForegroundColor Yellow
}
# -- Groups -- Patterns 1-4 cover the role-assignable/PIM-for-Groups matrix; Azure* groups cover the Azure Groups sheet; $emptyAzure deliberately gets NO members (negative test), $prefixOnly deliberately gets NO roles, and the access-package target group stays EMPTY so the MANUAL package is what delivers its membership.
$pattern2 = Get-OrCreateGroup $GroupNames.Pattern2 $true
$pattern1 = Get-OrCreateGroup $GroupNames.Pattern1 $true
$pattern4 = Get-OrCreateGroup $GroupNames.Pattern4
$azureRoleAssignable = Get-OrCreateGroup $GroupNames.AzureRoleAssignable $true
$prefixOnly = Get-OrCreateGroup $GroupNames.PrefixOnly
$tier0Group = Get-OrCreateGroup $GroupNames.Tier0 $true
$nestedChild = Get-OrCreateGroup $GroupNames.NestedChild
$roleAssignableNoRoles = Get-OrCreateGroup $GroupNames.RoleAssignableNoRoles $true
$faultyPim = Get-OrCreateGroup $GroupNames.FaultyPim $true
$null = Get-OrCreateGroup $GroupNames.AccessPackage
$activeRoleNoPim = Get-OrCreateGroup $GroupNames.ActiveRoleNoPim $true
if ($RunAzure) {
    $pattern3 = Get-OrCreateGroup $GroupNames.Pattern3
    $azureSubscription = Get-OrCreateGroup $GroupNames.AzureSubscription
    $azureRoot = Get-OrCreateGroup $GroupNames.AzureRoot
    $azureEligible = Get-OrCreateGroup $GroupNames.AzureEligible
    $azureActive = Get-OrCreateGroup $GroupNames.AzureActive
    $azurePrivileged = Get-OrCreateGroup $GroupNames.AzurePrivileged
    $azurePimMembers = Get-OrCreateGroup $GroupNames.AzurePimMembers
    $azurePimNoPermanentMembers = Get-OrCreateGroup $GroupNames.AzurePimNoPermanent
    $emptyAzure = Get-OrCreateGroup $GroupNames.EmptyAzure
}
# Permanent (direct) members. Pattern 2 and the Tier 0 group are PIM-only; the faulty group is the deliberate permanent-member case.
$u1Id, $u2Id, $u3Id = @($testUsers.Id)
$permanentMembers = @(
    @($pattern1, $u2Id), @($pattern4, $u1Id), @($azureRoleAssignable, $u1Id), @($prefixOnly, $u3Id),
    @($faultyPim, $u1Id), @($activeRoleNoPim, $u2Id)
)
if ($RunAzure) {
    $permanentMembers += @(
        @($pattern3, $u3Id), @($azureSubscription, $u2Id), @($azureRoot, $u3Id), @($azureEligible, $u1Id),
        @($azureActive, $u2Id), @($azurePrivileged, $u3Id), @($azurePimMembers, $u2Id)
    )
}
foreach ($pm in $permanentMembers) {
    $r = Add-GroupMember $pm[0].Id $pm[1]
    if ($r -like 'failed*') {
        Write-Status "$($pm[0].DisplayName) member $(@($testUsers | Where-Object Id -EQ $pm[1]).UserPrincipalName): $r"
    }
}
# The round-robin loop before v3.8 made test user 1 a permanent member of both PIM-only groups.
foreach ($g in @($pattern2, $tier0Group)) {
    Write-Status "Remove permanent member $($testUsers[0].UserPrincipalName) from '$($g.DisplayName)': $(Remove-PermanentGroupMember $g.Id $u1Id)"
}
Write-Status "Owner $($testUsers[2].UserPrincipalName) -> '$($tier0Group.DisplayName)': $(Add-GroupOwner $tier0Group.Id $u3Id)" -ForegroundColor Cyan
Write-Status "Disabled account -> Pattern 1: $(Add-GroupMember $pattern1.Id $disabledUser.Id)"  # Pattern 1 holds eligible Global Reader, so the account reaches 'inactive admins' with Account Enabled = False
Write-Status "Nested child member: $(Add-GroupMember $nestedChild.Id $testUsers[2].Id)"
Write-Status "Role Assignable No Roles member: $(Add-GroupMember $roleAssignableNoRoles.Id $testUsers[0].Id)"
# Guests cannot be created without an invitation, so an existing one is used. Pattern 1 holds eligible Global Reader and has no PIM for Groups.
if ($GuestUpn) {
    $guest = Get-GuestByUpnOrMail $GuestUpn
    if ($guest) {
        $ResolvedGuestUpn = [string]$guest.userPrincipalName
        Write-Status "Guest $GuestUpn -> Pattern 1: $(Add-GroupMember $pattern1.Id $guest.Id)"
    } else {
        Write-Status "Guest ${GuestUpn}: failed: no existing guest matched by userPrincipalName or mail; invite the guest first or pass its resource-tenant UPN"
    }
}
# NESTED GROUP: the parent MUST NOT be role-assignable - Entra rejects group members on those, which is why nesting into the Tier 0 group failed silently in v2.5/v2.6. Azure Subscription Reader is a plain security group, so the child's member reaches it transitively and must appear in that group's Members column on the azure groups sheet.
if ($RunAzure) {
    Write-Status "Nested child -> '$Prefix Azure Subscription Reader': $(Add-GroupMember $azureSubscription.Id $nestedChild.Id)" -ForegroundColor Cyan
}
# -- Dynamic group -- named OUTSIDE $Prefix so -NamingPrefix does NOT discover it: only then does it appear in the report's 'Other Groups' column, which is the only place the (Dynamic)/(Static) label renders. Also the regression test for Invoke-PrivilegedAccessAudit.ps1 v16.43+ skipping PIM-for-Groups calls on dynamic groups. Needs Entra ID P1; failure is non-fatal.
$dynamic = @(Get-GraphItems "groups?`$filter=$([uri]::EscapeDataString("displayName eq '$($DynamicGroupName -replace "'", "''")'"))&`$select=id,displayName") | Select-Object -First 1
if (!$dynamic) {
    try {
        $dynamic = Invoke-Graph -Method POST -Path 'groups' -Body @{
            displayName                   = $DynamicGroupName
            mailEnabled                   = $false
            mailNickname                  = "dynnonprefix$([guid]::NewGuid().ToString('N').Substring(0,6))"
            securityEnabled               = $true
            groupTypes                    = @('DynamicMembership')
            membershipRule                = '(user.userPrincipalName -startsWith "pimreporttest")'
            membershipRuleProcessingState = 'On'
        }
        Write-Status "Dynamic group '$DynamicGroupName': created" -ForegroundColor Cyan
    } catch {
        Write-Status "Dynamic group '$DynamicGroupName': failed: $(Get-GraphErrorText $_)"
    }
} else {
    Write-Status "Dynamic group '$DynamicGroupName': already exists"
}
if ($dynamic) { Register-PopulateGraphObject -Collection 'groups' -Object $dynamic -Adopted | Out-Null }
# -- Entra/PIM-for-Groups patterns -- Pattern 2 active Global Reader + PIM membership; Pattern 1 eligible Global Reader + permanent membership; Pattern 3 PIM membership, no Entra role; Pattern 4 neither. $azureRoleAssignable gets an eligible Entra role AND Azure RBAC (combined-grant finding). $tier0Group gets an ELIGIBLE TIER 0 role so the Tier 0 sheet has data.
function Get-RoleDefId {
    param([string]$Name)
    $escapedName = $Name -replace "'", "''"
    $filter = [uri]::EscapeDataString("displayName eq '$escapedName'")
    $r = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions?`$filter=$filter"
    $definitions = @($r.value | Where-Object { [string]$_.displayName -ceq $Name })
    if ($definitions.Count -ne 1 -or -not $definitions[0].id) {
        throw "Expected one role definition named '$Name'; found $($definitions.Count)."
    }
    [string]$definitions[0].id
}
$globalReaderId = Get-RoleDefId 'Global Reader'
$tier0RoleId = Get-RoleDefId $Tier0TestRole
Write-Status "Pattern 2 Entra Global Reader active: $(New-GraphSchedule 'roleAssignmentScheduleRequests' $pattern2.Id $globalReaderId)"
Write-Status "Pattern 1 Entra Global Reader eligible: $(New-GraphSchedule 'roleEligibilityScheduleRequests' $pattern1.Id $globalReaderId)"
Write-Status "Azure+Entra group Global Reader eligible: $(New-GraphSchedule 'roleEligibilityScheduleRequests' $azureRoleAssignable.Id $globalReaderId)"
Write-Status "Tier0 group '$Tier0TestRole' eligible: $(New-GraphSchedule 'roleEligibilityScheduleRequests' $tier0Group.Id $tier0RoleId)"
Write-Status "Faulty PIM group Global Reader eligible: $(New-GraphSchedule 'roleEligibilityScheduleRequests' $faultyPim.Id $globalReaderId)"
# Direct user assignments (ENTRA-USER-DIRECT-ACTIVE: High when permanent, Medium when time-bound; none for eligible or for the service
# account), and an active role on a group without PIM for Groups (ENTRA-GROUP-ACTIVE-NO-PIMGROUPS).
$securityReaderId = Get-RoleDefId 'Security Reader'
$reportsReaderId = Get-RoleDefId 'Reports Reader'
Write-Status "$($testUsers[0].UserPrincipalName) direct Global Reader active: $(New-GraphSchedule 'roleAssignmentScheduleRequests' $u1Id $globalReaderId -Permanent)"
Write-Status "$($testUsers[1].UserPrincipalName) direct Security Reader active: $(New-GraphSchedule 'roleAssignmentScheduleRequests' $u2Id $securityReaderId)"
Write-Status "$($testUsers[1].UserPrincipalName) direct Reports Reader eligible: $(New-GraphSchedule 'roleEligibilityScheduleRequests' $u2Id $reportsReaderId)"
Write-Status "$serviceUpn direct Global Reader active: $(New-GraphSchedule 'roleAssignmentScheduleRequests' $serviceUser.id $globalReaderId -Permanent)"
Write-Status "'$($GroupNames.ActiveRoleNoPim)' Global Reader active: $(New-GraphSchedule 'roleAssignmentScheduleRequests' $activeRoleNoPim.id $globalReaderId -Permanent)"
Write-Status "Pattern 2 PIM membership eligible: $(New-GroupPimMembership $pattern2.Id $testUsers[0].Id)"
if ($RunAzure) {
    Write-Status "Pattern 3 PIM membership eligible: $(New-GroupPimMembership $pattern3.Id $testUsers[2].Id)"
    Write-Status "Azure subscription PIM membership eligible: $(New-GroupPimMembership $azurePimMembers.Id $testUsers[1].Id)"
    Write-Status "Azure PIM eligible membership: $(New-GroupPimMembership $azurePimNoPermanentMembers.Id $testUsers[2].Id)" -ForegroundColor Cyan
    Write-Status "Azure PIM time-bound active membership: $(New-GroupPimActiveMembership $azurePimNoPermanentMembers.Id $testUsers[2].Id)" -ForegroundColor Cyan
}
Write-Status "Tier0 group PIM membership eligible: $(New-GroupPimMembership $tier0Group.Id $testUsers[0].Id)"
Write-Status "Faulty PIM group PIM membership eligible: $(New-GroupPimMembership $faultyPim.Id $testUsers[0].Id)"
# -- ACTIVE PIM membership -- time-bound adminAssign, so 'Active members (UPNs)' is non-empty.
Write-Status "Pattern 2 PIM membership ACTIVE (time-bound): $(New-GroupPimActiveMembership $pattern2.Id $testUsers[1].Id)" -ForegroundColor Cyan
Write-Status "Tier0 group PIM membership ACTIVE (time-bound): $(New-GroupPimActiveMembership $tier0Group.Id $testUsers[1].Id)" -ForegroundColor Cyan
# -- NON-DEFAULT PIM-for-Groups policy -- max activation $GroupMaxActivation (not the PT8H default) + justification required on activation. Proves 'Max activation time' and 'Justification required' are really being read rather than defaulted.
foreach ($g in @(@{
            N = 'Pattern 2'
            G = $pattern2
        }, @{
            N = 'Tier0 group'
            G = $tier0Group
        })) {
    $pid2 = Get-PimPolicyId $g.G.Id 'Group' 'member'
    Write-Status "$($g.N) policy max activation -> ${GroupMaxActivation}: $(Set-PimPolicyRule $pid2 'Expiration_EndUser_Assignment' @{'@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyExpirationRule';isExpirationRequired=$true;maximumDuration=$GroupMaxActivation})" -ForegroundColor Cyan
    Write-Status "$($g.N) policy justification required: $(Set-PimPolicyRule $pid2 'Enablement_EndUser_Assignment' @{'@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyEnablementRule';enabledRules=@('Justification','MultiFactorAuthentication')})" -ForegroundColor Cyan
}
# -- Entra ROLE policy on the Tier 0 test role -- non-default max activation + REQUIRES APPROVAL, so sheet 1 stops reading PT8H/No everywhere. The signed-in account is the approver.
$meId = [string](Get-MgContext).Account
$approver = Get-UserByUpn $meId
$rolePolicyId = Get-PimPolicyId '/' 'DirectoryRole' $tier0RoleId
Write-Status "'$Tier0TestRole' role max activation -> ${RoleMaxActivation}: $(Set-PimPolicyRule $rolePolicyId 'Expiration_EndUser_Assignment' @{'@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyExpirationRule';isExpirationRequired=$true;maximumDuration=$RoleMaxActivation})" -ForegroundColor Cyan
Write-Status "'$Tier0TestRole' role MFA, justification and ticketing required: $(Set-PimPolicyRule $rolePolicyId 'Enablement_EndUser_Assignment' @{'@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyEnablementRule';enabledRules=@('MultiFactorAuthentication','Justification','Ticketing')})" -ForegroundColor Cyan
foreach ($rule in @(@{
            Id     = 'Expiration_Admin_Eligibility'
            Caller = 'Admin'
            Level  = 'Eligibility'
        }, @{
            Id     = 'Expiration_Admin_Assignment'
            Caller = 'Admin'
            Level  = 'Assignment'
        })) {
    Write-Status "'$Tier0TestRole' $($rule.Caller) $($rule.Level.ToLowerInvariant()) assignments require expiration: $(Set-PimPolicyRule $rolePolicyId $rule.Id @{'@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyExpirationRule';isExpirationRequired=$true;maximumDuration='P180D'} $rule.Caller $rule.Level)" -ForegroundColor Cyan
}
if ($approver) {
    $approvalSetting = @{
        '@odata.type'                    = '#microsoft.graph.approvalSettings'
        isApprovalRequired               = $true
        isApprovalRequiredForExtension   = $false
        isRequestorJustificationRequired = $true
        approvalMode                     = 'SingleStage'
        approvalStages                   = @(@{
                '@odata.type'                   = '#microsoft.graph.unifiedApprovalStage'
                approvalStageTimeOutInDays      = 1
                isApproverJustificationRequired = $true
                escalationTimeInMinutes         = 0
                isEscalationEnabled             = $false
                primaryApprovers                = @(@{'@odata.type' = '#microsoft.graph.singleUser'; userId = $approver.Id })
            })
    }
    Write-Status "'$Tier0TestRole' role requires approval: $(Set-PimPolicyRule $rolePolicyId 'Approval_EndUser_Assignment' @{'@odata.type'='#microsoft.graph.unifiedRoleManagementPolicyApprovalRule';setting=$approvalSetting})" -ForegroundColor Cyan
} else {
    Write-Status "'$Tier0TestRole' role requires approval: skipped (could not resolve the signed-in account as an approver)" -ForegroundColor Yellow
}
if ($RunAzure) {
    # -- Azure roles -- Interactive Azure sign-in, then permanent Reader at root MG, subscription, and resource-group scopes plus PIM Reader schedules. ARM needs the FULL role definition path (/subscriptions/<id>/providers/Microsoft.Authorization/roleDefinitions/<guid>); Get-AzRoleDefinition returns only the bare GUID in .Id, and sending that yields 400 InvalidARMRequest "Invalid ARM resource scope". properties.scope is also not a settable request property, so it is omitted.
    $tenantId = (Get-MgContext).TenantId
    Connect-AzAccount -Tenant $tenantId -Subscription $SubscriptionId -ErrorAction Stop | Out-Null
    Set-AzContext -Subscription $SubscriptionId -ErrorAction Stop | Out-Null
    $subscriptionScope = "/subscriptions/$SubscriptionId"
    Write-Status "Azure subscription Reader: $(New-AzPermanentAssignment $subscriptionScope $azureSubscription.Id)"
    Write-Status "Azure subscription Reader (PIM-for-Groups members): $(New-AzPermanentAssignment $subscriptionScope $azurePimMembers.Id)"
    Write-Status "Azure subscription Reader (PIM-enabled group, no permanent members): $(New-AzPermanentAssignment $subscriptionScope $azurePimNoPermanentMembers.Id)" -ForegroundColor Cyan
    try {
        $root = Get-AzManagementGroup -ErrorAction Stop | Select-Object -First 1
        if (!$root) { throw 'No root management group was returned.' }
        $rootScope = "/providers/Microsoft.Management/managementGroups/$($root.Name)"
        Write-Status "Azure root management-group Reader: $(New-AzPermanentAssignment $rootScope $azureRoot.Id)"
    } catch {
        Write-Status "Azure root management-group Reader: failed: $($_.Exception.Message)"
    }
    $rg = Get-AzResourceGroup -Name $ResourceGroupName -ErrorAction SilentlyContinue
    try {
        if (!$rg) { $rg = New-AzResourceGroup -Name $ResourceGroupName -Location $Location -ErrorAction Stop }
        Add-PopulateStateChange -Type 'AzureResourceGroup' -Key "$SubscriptionId|$ResourceGroupName" -Details @{
            subscriptionId = $SubscriptionId
            name           = $ResourceGroupName
        } | Out-Null
        $scope = "$subscriptionScope/resourceGroups/$ResourceGroupName"
        $reader = Get-AzRoleDefinition -Name Reader
        Write-Status "Azure resource-group Reader: $(New-AzPermanentAssignment $scope $pattern3.Id)"
        Write-Status "Azure resource-group Contributor (privileged finding): $(New-AzPermanentAssignment $scope $azurePrivileged.Id 'Contributor')"
        Write-Status "Azure resource-group Reader (role-assignable group): $(New-AzPermanentAssignment $scope $azureRoleAssignable.Id)"
        Write-Status "Azure resource-group Reader (empty group, must NOT appear in report): $(New-AzPermanentAssignment $scope $emptyAzure.Id)"
        Write-Status "Azure resource-group Contributor DIRECT to $($testUsers[1].UserPrincipalName) (direct user finding): $(New-AzPermanentAssignment $scope $testUsers[1].Id 'Contributor')"
        Write-Status "Azure Reader eligible: $(New-AzPimRequest 'roleEligibilityScheduleRequests' $scope $azureEligible.Id $reader.Id)"
        Write-Status "Azure Reader active: $(New-AzPimRequest 'roleAssignmentScheduleRequests' $scope $azureActive.Id $reader.Id)"
    } catch {
        Write-Status "Azure resource-group/PIM cases: failed: $($_.Exception.Message)"
    }
} else {
    Write-Host 'Azure resource, role, and PIM cases skipped because -SubscriptionId was not supplied.' -ForegroundColor DarkGray
}
# -- MANUAL STEP -- The access package is intentionally NOT automated (see header). Build it by hand once, then rerun the report.
Write-Host "`nMANUAL STEP - access package (one-off, not automated):" -ForegroundColor Yellow
@("Entra admin center > Identity governance > Entitlement management > Catalogs > New catalog: '$Prefix Catalog' (enabled, not visible to external users)."
    "In that catalog > Resources > Add resources > Groups and Teams > add '$Prefix Access Package Delivered'."
    "Access packages > New access package: '$Prefix Access Package', in catalog '$Prefix Catalog'."
    "  Resource roles > Groups and Teams > '$Prefix Access Package Delivered' > role = Member."
    "  Requests > 'None (administrator direct assignments only)'; no approval needed."
    "Open the access package > Assignments > New assignment > add $($testUsers[0].UserPrincipalName) > Assign."
    "That user then becomes a member of '$Prefix Access Package Delivered' via entitlement management, which is what the report reads."
) | ForEach-Object { Write-Host "  - $_" }
# -- CIS Microsoft 365 Foundations Benchmark v7.0.0 (populate v4.7) --
# Tenant-wide Conditional Access (5.2.2.x), authentication methods and password protection (5.2.3.x), and the 5.3.x admin exclusion.
# Each change stores the value it replaced in test-tenant.state.json; -Cleanup restores it.
# Not automated: 5.2.2.14 (needs IP ranges), 5.2.3.3 (on-premises), 5.2.3.4 (review only), 5.2.3.10 (companion apps: property not verified).
function ConvertTo-CisHashtable {
    param($Value)
    if ($null -eq $Value) { return $null }
    ConvertFrom-Json -AsHashtable -InputObject (ConvertTo-Json -InputObject $Value -Depth 20)
}
function Set-CisConditionalAccessPolicy {
    param(
        [Parameter(Mandatory)][string]$Control,
        [Parameter(Mandatory)][string]$Description,
        [hashtable]$Conditions = @{},
        [hashtable]$Grant,
        [hashtable]$Session,
        [string]$Version = 'v1.0'
    )
    $name = "$Prefix CIS $Control - $Description"
    try {
        $policyConditions = @{
            applications   = @{ includeApplications = @('All') }
            clientAppTypes = @('all')
            users          = $script:CisUsers
        }
        foreach ($key in $Conditions.Keys) { $policyConditions[$key] = $Conditions[$key] }
        $body = @{ displayName = $name; state = 'enabled'; conditions = $policyConditions }
        if ($Grant) { $body['grantControls'] = $Grant }
        if ($Session) { $body['sessionControls'] = $Session }
        $existing = @(Get-GraphItems 'identity/conditionalAccess/policies?$select=id,displayName' | Where-Object { [string]$_.displayName -ceq $name }) | Select-Object -First 1
        if ($existing) {
            $id = [string]$existing.id
            $null = Invoke-Graph -Method PATCH -Path "identity/conditionalAccess/policies/$id" -Body $body -Version $Version
            $status = 'updated'
        } else {
            $created = Invoke-Graph -Method POST -Path 'identity/conditionalAccess/policies' -Body $body -Version $Version
            $id = [string]$created.id
            $status = 'created'
        }
        $null = Add-PopulateStateChange -Type 'ConditionalAccessPolicy' -Key $id -Details @{ id = $id; displayName = $name; version = $Version }
        Write-Status "CIS $Control policy '$name': $status"
    } catch {
        Write-Status "CIS $Control policy '$name': failed: $(Get-GraphErrorText $_)"
    }
}
function Set-CisNamedLocation {
    $name = "$Prefix CIS 5.2.2.15 - Allowed countries"
    try {
        $body = @{
            '@odata.type'                     = '#microsoft.graph.countryNamedLocation'
            displayName                       = $name
            countriesAndRegions               = @($CisAllowedCountries)
            includeUnknownCountriesAndRegions = $false
        }
        $existing = @(Get-GraphItems 'identity/conditionalAccess/namedLocations?$select=id,displayName' | Where-Object { [string]$_.displayName -ceq $name }) | Select-Object -First 1
        if ($existing) {
            $id = [string]$existing.id
            $null = Invoke-Graph -Method PATCH -Path "identity/conditionalAccess/namedLocations/$id" -Body $body
            $status = 'updated'
        } else {
            $created = Invoke-Graph -Method POST -Path 'identity/conditionalAccess/namedLocations' -Body $body
            $id = [string]$created.id
            $status = 'created'
        }
        $null = Add-PopulateStateChange -Type 'NamedLocation' -Key $id -Details @{ id = $id; displayName = $name }
        Write-Status "CIS 5.2.2.15 location '$name': $status"
        $id
    } catch {
        Write-Status "CIS 5.2.2.15 location '$name': failed: $(Get-GraphErrorText $_)"
        $null
    }
}
function Set-CisAuthenticationMethod {
    param(
        [Parameter(Mandatory)][string]$Control,
        [Parameter(Mandatory)][string]$MethodId,
        [Parameter(Mandatory)][string]$ODataType,
        [Parameter(Mandatory)][hashtable]$Change
    )
    $path = "policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$MethodId"
    try {
        $current = ConvertTo-CisHashtable (Invoke-Graph -Path $path)
        $restore = @{ '@odata.type' = $ODataType }
        foreach ($key in $Change.Keys) { $restore[$key] = $current[$key] }
        # Add-PopulateStateChange keeps the first recorded value, so re-runs do not overwrite the original state.
        $null = Add-PopulateStateChange -Type 'AuthenticationMethodConfiguration' -Key $MethodId -Details @{ restoreBody = $restore }
        $body = @{ '@odata.type' = $ODataType }
        foreach ($key in $Change.Keys) { $body[$key] = $Change[$key] }
        $null = Invoke-Graph -Method PATCH -Path $path -Body $body
        Write-Status "CIS $Control $MethodId authentication method: updated"
    } catch {
        Write-Status "CIS $Control $MethodId authentication method: failed: $(Get-GraphErrorText $_)"
    }
}
function Set-CisSystemPreferredMfa {
    try {
        $policy = Invoke-Graph -Path 'policies/authenticationMethodsPolicy' -Version 'beta'
        $before = ConvertTo-CisHashtable ($policy.PSObject.Properties['systemCredentialPreferences']?.Value)
        if (-not $before) { $before = @{ '@odata.type' = '#microsoft.graph.systemCredentialPreferences'; state = 'default' } }
        $null = Add-PopulateStateChange -Type 'AuthenticationMethodsPolicy' -Key 'systemCredentialPreferences' -Details @{ restoreBody = @{ systemCredentialPreferences = $before } }
        $null = Invoke-Graph -Method PATCH -Path 'policies/authenticationMethodsPolicy' -Version 'beta' -Body @{
            systemCredentialPreferences = @{ '@odata.type' = '#microsoft.graph.systemCredentialPreferences'; state = 'enabled' }
        }
        Write-Status 'CIS 5.2.3.6 system-preferred MFA: updated'
    } catch {
        Write-Status "CIS 5.2.3.6 system-preferred MFA: failed: $(Get-GraphErrorText $_)"
    }
}
function Set-CisPasswordRuleSettings {
    $templateId = '5cf42378-d67d-4f36-ba46-e8b86229381d' # Password Rule Settings directory-setting template
    # Value names and types confirmed from GET beta directorySettingTemplates/{id} (Password Rule Settings).
    $wanted = [ordered]@{
        EnableBannedPasswordCheck           = 'True'
        BannedPasswordList                  = ($CisBannedPasswords -join "`t")
        EnableBannedPasswordCheckOnPremises = 'False'
        BannedPasswordCheckOnPremisesMode   = 'Audit'
        LockoutThreshold                    = [string]$CisLockoutThreshold
        LockoutDurationInSeconds            = [string]$CisLockoutDurationSeconds
    }
    try {
        $existing = @(Get-GraphItems 'settings' -Version 'beta' | Where-Object { [string]$_.templateId -ieq $templateId }) | Select-Object -First 1
        if ($existing) {
            $before = @(ConvertTo-CisHashtable ($existing.values))
            $merged = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $before) {
                if ($wanted.Contains($item['name'])) {
                    $merged.Add(@{ name = $item['name']; value = $wanted[$item['name']] })
                } else {
                    $merged.Add($item)
                }
            }
            foreach ($settingName in $wanted.Keys) {
                if (-not @($before | Where-Object { $_['name'] -eq $settingName }).Count) {
                    $merged.Add(@{ name = $settingName; value = $wanted[$settingName] })
                }
            }
            $null = Add-PopulateStateChange -Type 'DirectorySetting' -Key ([string]$existing.id) -Details @{ id = [string]$existing.id; created = $false; before = $before }
            $null = Invoke-Graph -Method PATCH -Path "settings/$($existing.id)" -Version 'beta' -Body @{ values = @($merged) }
            $status = 'updated'
        } else {
            $created = Invoke-Graph -Method POST -Path 'settings' -Version 'beta' -Body @{
                templateId = $templateId
                values     = @($wanted.Keys | ForEach-Object { @{ name = $_; value = $wanted[$_] } })
            }
            $null = Add-PopulateStateChange -Type 'DirectorySetting' -Key ([string]$created.id) -Details @{ id = [string]$created.id; created = $true }
            $status = 'created'
        }
        Write-Status "CIS 5.2.3.2, 5.2.3.8, 5.2.3.9 password protection and lockout: $status"
    } catch {
        Write-Status "CIS 5.2.3.2, 5.2.3.8, 5.2.3.9 password protection and lockout: failed: $(Get-GraphErrorText $_)"
    }
}
if ($ApplyCisBaseline) {
    $caScopeGroup = Get-OrCreateGroup $GroupNames.CisScope
    foreach ($u in @($testUsers)) { Write-Status "CIS scope member $($u.userPrincipalName): $(Add-GroupMember $caScopeGroup.Id $u.Id)" }
    $script:CisUsers = if ($CisCaTargetAllUsers) { @{ includeUsers = @('All') } } else { @{ includeGroups = @([string]$caScopeGroup.id) } }
    $script:CisUsers['excludeUsers'] = @([string]$script:CisExcludedUser.id)

    $sfHours = @{ isEnabled = $true; type = 'hours'; value = $CisSignInFrequencyHours; authenticationType = 'primaryAndSecondaryAuthentication'; frequencyInterval = 'timeBased' }
    $sfEveryTime = @{ isEnabled = $true; authenticationType = 'primaryAndSecondaryAuthentication'; frequencyInterval = 'everyTime' }
    $sfDays = @{ isEnabled = $true; type = 'days'; value = $CisReauthDays; authenticationType = 'primaryAndSecondaryAuthentication'; frequencyInterval = 'timeBased' }
    $mfaGrant = @{ operator = 'OR'; builtInControls = @('mfa') }
    $blockGrant = @{ operator = 'OR'; builtInControls = @('block') }
    $compliantGrant = @{ operator = 'OR'; builtInControls = @('compliantDevice') }
    $phishingResistantGrant = @{ operator = 'OR'; authenticationStrength = @{ id = '00000000-0000-0000-0000-000000000004' } }
    $intuneEnrollmentApp = 'd4ebce55-015a-49b5-a083-c84d1797ae8c'

    Set-CisConditionalAccessPolicy -Control '5.2.2.1' -Description 'Require MFA for admin scope' -Grant $mfaGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.2' -Description 'Require MFA for all users' -Grant $mfaGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.3' -Description 'Block legacy authentication' -Conditions @{ clientAppTypes = @('exchangeActiveSync', 'other') } -Grant $blockGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.4' -Description 'Admin sign-in frequency and no persistent browser' -Grant $mfaGrant -Session @{ signInFrequency = $sfHours; persistentBrowser = @{ isEnabled = $true; mode = 'never' } }
    Set-CisConditionalAccessPolicy -Control '5.2.2.5' -Description 'Phishing-resistant MFA for admin scope' -Grant $phishingResistantGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.6' -Description 'High user risk: password change and MFA' -Conditions @{ userRiskLevels = @('high') } -Grant @{ operator = 'AND'; builtInControls = @('mfa', 'passwordChange') } -Session @{ signInFrequency = $sfEveryTime }
    Set-CisConditionalAccessPolicy -Control '5.2.2.7' -Description 'Medium and high sign-in risk: MFA every time' -Conditions @{ signInRiskLevels = @('high', 'medium') } -Grant $mfaGrant -Session @{ signInFrequency = $sfEveryTime }
    Set-CisConditionalAccessPolicy -Control '5.2.2.8' -Description 'Block medium and high sign-in risk' -Conditions @{ signInRiskLevels = @('high', 'medium') } -Grant $blockGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.9' -Description 'Require managed device' -Grant $compliantGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.10' -Description 'Register security info requires managed device' -Conditions @{ applications = @{ includeUserActions = @('urn:user:registersecurityinfo') } } -Grant $compliantGrant
    # The Microsoft Intune Enrollment service principal exists only in tenants where Intune enrollment has been used or provisioned.
    $intuneEnrollmentSp = $null
    try {
        $intuneEnrollmentSp = @(Get-GraphItems "servicePrincipals?`$filter=appId eq '$intuneEnrollmentApp'&`$select=id") | Select-Object -First 1
    } catch {
        Write-Verbose "Intune Enrollment service principal lookup failed: $(Get-GraphErrorText $_)"
    }
    if ($intuneEnrollmentSp) {
        Set-CisConditionalAccessPolicy -Control '5.2.2.11' -Description 'Intune enrollment: sign-in frequency every time' -Conditions @{ applications = @{ includeApplications = @($intuneEnrollmentApp) } } -Grant $mfaGrant -Session @{ signInFrequency = $sfEveryTime }
    } else {
        Write-Status "CIS 5.2.2.11 policy: skipped (Microsoft Intune Enrollment service principal $intuneEnrollmentApp is not provisioned in this tenant)" -ForegroundColor Yellow
    }
    Set-CisConditionalAccessPolicy -Control '5.2.2.12' -Description 'Block device code flow' -Conditions @{ authenticationFlows = @{ transferMethods = 'deviceCodeFlow' } } -Grant $blockGrant
    Set-CisConditionalAccessPolicy -Control '5.2.2.13' -Description 'Periodic reauthentication' -Session @{ signInFrequency = $sfDays }
    $allowedLocationId = Set-CisNamedLocation
    if ($allowedLocationId) {
        Set-CisConditionalAccessPolicy -Control '5.2.2.15' -Description 'Block sign-ins outside allowed countries' -Conditions @{ locations = @{ includeLocations = @('All'); excludeLocations = @($allowedLocationId) } } -Grant $blockGrant
    }
    # secureSignInSession (token protection) exists only in the beta Graph API.
    Set-CisConditionalAccessPolicy -Control '5.2.2.16' -Description 'Token protection for Exchange, SharePoint and Teams on Windows' -Version 'beta' -Conditions @{
        applications   = @{ includeApplications = @('00000002-0000-0ff1-ce00-000000000000', '00000003-0000-0ff1-ce00-000000000000', 'cc15fd57-2c6c-4117-a88c-83b1d56b4bbe') }
        clientAppTypes = @('mobileAppsAndDesktopClients')
        platforms      = @{ includePlatforms = @('windows') }
    } -Session @{ secureSignInSession = @{ isEnabled = $true } }
    Set-CisConditionalAccessPolicy -Control '5.2.2.17' -Description 'Block authentication transfer' -Conditions @{ authenticationFlows = @{ transferMethods = 'authenticationTransfer' } } -Grant $blockGrant

    # 5.2.3.x authentication methods and password protection
    $authenticatorFeature = @{ state = 'enabled'; includeTarget = @{ targetType = 'group'; id = 'all_users' } }
    Set-CisAuthenticationMethod -Control '5.2.3.1' -MethodId 'MicrosoftAuthenticator' -ODataType '#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration' -Change @{
        state           = 'enabled'
        featureSettings = @{
            displayAppInformationRequiredState      = $authenticatorFeature
            displayLocationInformationRequiredState = $authenticatorFeature
        }
    }
    Set-CisAuthenticationMethod -Control '5.2.3.5' -MethodId 'Sms' -ODataType '#microsoft.graph.smsAuthenticationMethodConfiguration' -Change @{ state = 'disabled' }
    Set-CisAuthenticationMethod -Control '5.2.3.5' -MethodId 'Voice' -ODataType '#microsoft.graph.voiceAuthenticationMethodConfiguration' -Change @{ state = 'disabled' }
    Set-CisAuthenticationMethod -Control '5.2.3.7' -MethodId 'Email' -ODataType '#microsoft.graph.emailAuthenticationMethodConfiguration' -Change @{ state = 'disabled' }
    Set-CisSystemPreferredMfa
    Set-CisPasswordRuleSettings

    Write-Host "CIS 5.3.x: '$($script:CisExcludedUser.userPrincipalName)' is excluded from the CIS Conditional Access policies (excludeUsers)." -ForegroundColor DarkGray
}

# -- Expected results -- written as machine-readable checks; 'Test-AuditReport.ps1' reads this file and the report workbook.
$u1, $u2, $u3 = @($testUsers.UserPrincipalName)
$p2 = "$Prefix Pattern 2 - Entra Active PIM Members"
$t0 = "$Prefix Tier0 Eligible PIM Members"
# Deliberately not a real account: exercises ADMIN-BREAKGLASS-MISSING without touching real emergency-access accounts.
$breakGlassTestUpn = "pimreporttestbreakglass@$domain"
$reportCommand = "pwsh -NoProfile -File '.\Invoke-PrivilegedAccessAudit.ps1' -NamingPrefix '$Prefix' -BreakGlassUpn '$breakGlassTestUpn' -ServiceAccountPrefix 'svc'"
function New-Check {
    param(
        [string]$Id,
        [string]$Description,
        [string]$Sheet,
        [hashtable]$Where,
        [hashtable]$Equals = @{},
        [hashtable]$Contains = @{},
        [hashtable]$NotContains = @{},
        [switch]$Absent,
        [switch]$Optional
    )
    [ordered]@{
        id          = $Id
        description = $Description
        sheet       = $Sheet
        where       = $Where
        equals      = $Equals
        contains    = $Contains
        notContains = $NotContains
        absent      = [bool]$Absent
        optional    = [bool]$Optional
    }
}
$checks = @(
    New-Check 'role-policy-tier0' "'$Tier0TestRole' shows the R7 activation and permanent-assignment controls, requires approval, and is eligible to the Tier 0 PIM group" 'PIM Role Configurations' @{RoleName = $Tier0TestRole } -Equals @{
        MaxActivation                            = $RoleMaxActivation
        'Requires Approval'                      = 'Yes'
        'MFA required on activation'             = 'Yes'
        'Justification required'                 = 'Yes'
        'Ticketing required'                     = 'Yes'
        'Permanent eligible assignments allowed' = 'No'
        'Permanent active assignments allowed'   = 'No'
    } -Contains @{
        EligibleAssignments = "$t0 [PIM-enabled-group: Yes"
        'PIM notifications' = 'Notification_'
    }
    New-Check 'role-global-reader-window' 'Global Reader lists Pattern 2 as a time-bound active group, and Pattern 1 and Azure Plus Entra as eligible groups' 'PIM Role Configurations' @{RoleName = 'Global Reader' } -Contains @{
        ActiveAssignments   = "$p2 [PIM-enabled-group: Yes; time-bound"
        EligibleAssignments = @("$Prefix Pattern 1 - Entra Eligible Permanent Members [PIM-enabled-group: No]", "$Prefix Azure Plus Entra Role Assignable [PIM-enabled-group: No]")
    }
    New-Check 'entra-pattern2' "Pattern 2: policy $GroupMaxActivation + justification; eligible $u1, active $u2, no permanent members" 'entra groups' @{'Group name' = $p2 } -Equals @{
        'PIM for Groups enabled'   = 'Yes'
        'Max activation time'      = $GroupMaxActivation
        'Justification required'   = 'Yes'
        'Permanent members (UPNs)' = ''
    } -Contains @{
        'Eligible members (UPNs)' = $u1
        'Active members (UPNs)'   = $u2
    } -NotContains @{
        issues = 'bypass activation'
    }
    New-Check 'entra-tier0-group' "Tier 0 group: role-assignable, assigned membership, policy $GroupMaxActivation + justification, eligible for '$Tier0TestRole'; eligible $u1, active $u2, no permanent members, owner $u3" 'entra groups' @{'Group name' = $t0 } -Equals @{
        'PIM for Groups enabled'   = 'Yes'
        'Max activation time'      = $GroupMaxActivation
        'Justification required'   = 'Yes'
        'Role assignable'          = 'Yes'
        'Membership type'          = 'Assigned'
        'Permanent members (UPNs)' = ''
    } -Contains @{
        'Eligible Entra roles'    = $Tier0TestRole
        'Eligible members (UPNs)' = $u1
        'Active members (UPNs)'   = $u2
        'Owners (UPNs)'           = $u3
        issues                    = 'has owners'
    } -NotContains @{
        issues = 'bypass activation'
    }
    New-Check 'entra-faulty-pim-group' "Faulty PIM group: PIM for Groups, eligible Global Reader; $u1 is both eligible and permanent, and is flagged" 'entra groups' @{'Group name' = "$Prefix Faulty PIM Group Permanent Member" } -Equals @{
        'PIM for Groups enabled' = 'Yes'
        'Role assignable'        = 'Yes'
    } -Contains @{
        'Eligible Entra roles'     = 'Global Reader'
        'Eligible members (UPNs)'  = $u1
        'Permanent members (UPNs)' = $u1
        issues                     = 'bypass activation'
    }
    New-Check 'finding-faulty-pim-group' 'Findings: PIMGROUP-PERMANENT-MEMBERS (High) for the faulty PIM group' 'Findings' @{
        CheckId = 'PIMGROUP-PERMANENT-MEMBERS'
        Object  = "$Prefix Faulty PIM Group Permanent Member"
    } -Equals @{ Severity = 'High' } -Contains @{ Detail = $u1 }
    New-Check 'finding-pattern2-no-permanent' 'Findings: no PIMGROUP-PERMANENT-MEMBERS for Pattern 2' 'Findings' @{
        CheckId = 'PIMGROUP-PERMANENT-MEMBERS'
        Object  = $p2
    } -Absent
    New-Check 'finding-group-privileged-owner' "Findings: GROUP-PRIVILEGED-OWNER (High) for the Tier 0 group, naming $u3 as not Tier 0" 'Findings' @{
        CheckId = 'GROUP-PRIVILEGED-OWNER'
        Object  = $t0
    } -Equals @{ Severity = 'High' } -Contains @{ Detail = @('not Tier 0:', $u3); Remediation = 'Remove group owners' }
    New-Check 'finding-tier0-group-protected' "Findings: no GROUP-TIER0-NOT-PROTECTED for role-assignable '$t0'" 'Findings' @{
        CheckId = 'GROUP-TIER0-NOT-PROTECTED'
        Object  = $t0
    } -Absent
    New-Check 'azure-group-columns' 'azure groups has the shared leading columns (Group ID, Membership type = Assigned)' 'azure groups' @{
        'Group name' = "$Prefix Azure Subscription Reader"
    } -Equals @{ 'Membership type' = 'Assigned' } -Contains @{ 'Group ID' = '-' }
    New-Check 'azure-role-policies-sheet' "Azure Role Policies has a row for Owner at /subscriptions/$SubscriptionId with the policy read (max activation is an ISO duration)" 'Azure Role Policies' @{
        Scope = "/subscriptions/$SubscriptionId"
        Role  = 'Owner'
    } -Contains @{ 'Max activation' = 'PT' } -NotContains @{ 'MFA required' = 'Unknown'; 'Permanent active allowed' = 'Unknown' }
    New-Check 'azure-tier-column' "$u3 (Contributor on the test resource group) is 'Privileged', not Azure Tier 0" 'inactive admins' @{ UserAccount = $u3 } -Equals @{ 'Azure Tier' = 'Privileged' }
    New-Check 'azure-tier-group' "Azure Eligible (Reader only) has Azure Tier 'Other'" 'azure groups' @{ 'Group name' = "$Prefix Azure Eligible" } -Equals @{ 'Azure Tier' = 'Other' }
    New-Check 'summary-root-scope' 'Summary sheet records whether the root scope (/) was readable' 'Summary' @{ Item = 'Root scope (/)' } -Contains @{ Value = 'readable' } -NotContains @{ Value = 'not checked' }
    New-Check 'entra-pattern1' "Pattern 1: role-assignable, no PIM for Groups, eligible Global Reader; members include $u2 and $disabledUpn" 'entra groups' @{
        'Group name' = "$Prefix Pattern 1 - Entra Eligible Permanent Members"
    } -Equals @{
        'PIM for Groups enabled' = 'No'
        'Role assignable'        = 'Yes'
    } -Contains @{
        'Eligible Entra roles' = 'Global Reader'
        'Members (UPNs)'       = @($u2, $disabledUpn)
    }
    New-Check 'tier0-sheet' "Tier 0 sheet: '$Tier0TestRole' shows $RoleMaxActivation and 2 eligible users" 'Tier 0 role reduction' @{'Role name' = $Tier0TestRole } -Equals @{
        'Max activation time' = $RoleMaxActivation
        'Eligible users'      = '2'
    }
    New-Check 'admin-disabled' "$disabledUpn is on inactive admins with Account Enabled = False" 'inactive admins' @{UserAccount = $disabledUpn } -Equals @{'Account Enabled' = 'False' }
    New-Check 'finding-admin-disabled' "Findings: ADMIN-DISABLED for $disabledUpn" 'Findings' @{
        CheckId = 'ADMIN-DISABLED'
        Object  = $disabledUpn
    }
    New-Check 'azure-only-admin' "$u3 (Azure access only) is on inactive admins as 'Azure only' with Contributor listed" 'inactive admins' @{UserAccount = $u3 } -Equals @{'Highest Role Tier' = 'Azure only' } -Contains @{'Azure roles' = 'Contributor @' }
    New-Check 'azure-direct-user' "$u2 shows the direct permanent Contributor assignment and an issue for it" 'inactive admins' @{UserAccount = $u2 } -Contains @{
        'Azure roles' = @('Contributor @', '[direct, permanent]')
        issues        = 'directly assigned a permanent (non-PIM) Azure role'
    }
    New-Check 'finding-azure-direct-user' "Findings: AZ-USER-DIRECT-PERMANENT (High) for $u2" 'Findings' @{
        CheckId = 'AZ-USER-DIRECT-PERMANENT'
        Object  = $u2
    } -Equals @{Severity = 'High' } -Contains @{Detail = 'Contributor @' }
    New-Check 'azure-nested' "Azure Subscription Reader lists $u2 directly and $u3 via '$Prefix Nested Child'" 'azure groups' @{
        'Group name' = "$Prefix Azure Subscription Reader"
    } -Contains @{'Members (UPNs)' = @($u2, $u3) }
    New-Check 'azure-empty-excluded' "azure groups does not list '$Prefix Azure Empty No Members' (it has no members)" 'azure groups' @{
        'Group name' = "$Prefix Azure Empty No Members"
    } -Absent
    New-Check 'azure-eligible-not-standing' 'Azure Eligible is eligible-only, so it is not reported as standing access' 'azure groups' @{'Group name' = "$Prefix Azure Eligible" } -Contains @{'Eligible Azure roles' = 'Reader @' } -NotContains @{issues = @('standing', 'continuously') }
    New-Check 'finding-azure-eligible-not-standing' 'Findings: no AZ-GROUP-STANDING-MEMBERS for Azure Eligible' 'Findings' @{
        CheckId = 'AZ-GROUP-STANDING-MEMBERS'
        Object  = "$Prefix Azure Eligible"
    } -Absent
    New-Check 'azure-active-standing' 'Azure Active (time-bound active Reader, no PIM for Groups) is reported as standing access' 'azure groups' @{'Group name' = "$Prefix Azure Active" } -Contains @{
        'Active Azure roles' = 'Reader @'
        issues               = 'standing Azure access'
    }
    New-Check 'azure-privileged' 'Azure Privileged Contributor shows permanent Contributor and a privileged-role issue' 'azure groups' @{
        'Group name' = "$Prefix Azure Privileged Contributor"
    } -Contains @{
        'Permanent Azure roles' = 'Contributor @'
        issues                  = 'privileged Azure role'
    }
    New-Check 'azure-entra-and-azure' 'Azure Plus Entra Role Assignable is flagged for granting both Entra and Azure roles' 'azure groups' @{
        'Group name' = "$Prefix Azure Plus Entra Role Assignable"
    } -Contains @{issues = 'BOTH Entra' }
    New-Check 'azure-pim-group-permanent' "Azure Subscription PIM Members lists $u2 as a permanent member and flags it" 'azure groups' @{
        'Group name' = "$Prefix Azure Subscription PIM Members"
    } -Contains @{
        'Permanent members (UPNs)' = $u2
        issues                     = 'bypass activation'
    }
    New-Check 'azure-pim-no-permanent-members-info' 'Permanent Azure RBAC on a PIM-enabled group with no permanent members is informational, not a PIM-for-Azure recommendation' 'Findings' @{
        CheckId = 'AZ-GROUP-PERMANENT-ROLE'
        Object  = "$Prefix Azure PIM Active No Permanent Members"
    } -Equals @{Severity = 'Info' } -Contains @{
        Detail      = 'mediated by PIM for Groups'
        Remediation = 'no change to the Azure role assignment'
    }
    New-Check 'azure-pim-no-permanent-members-no-pim-for-azure-advice' 'The PIM-enabled group does not advise converting its Azure role assignment to PIM for Azure resources' 'Findings' @{
        CheckId = 'AZ-GROUP-PERMANENT-ROLE'
        Object  = "$Prefix Azure PIM Active No Permanent Members"
    } -NotContains @{Detail = 'use PIM for Azure resources' }
    New-Check 'dynamic-other-groups' "'$DynamicGroupName' appears as (Dynamic) in Other Groups for $u1, not in either group column" 'inactive admins' @{UserAccount = $u1 } -Contains @{
        'Other Groups' = "$DynamicGroupName (Dynamic)"
    } -NotContains @{
        'Role-granting groups'    = $DynamicGroupName
        'Prefix groups (no role)' = $DynamicGroupName
    }
    New-Check 'pim-groups-split' "$u3 lists '$Prefix Prefix Only No Roles' under Prefix groups (no role), not Role-granting groups" 'inactive admins' @{UserAccount = $u3 } -Contains @{
        'Prefix groups (no role)' = "$Prefix Prefix Only No Roles"
        'Role-granting groups'    = "$Prefix Pattern 3 - Azure PIM Members"
    } -NotContains @{
        'Role-granting groups' = "$Prefix Prefix Only No Roles"
    }
    New-Check 'summary-sheet' "Summary sheet records -NamingPrefix '$Prefix'" 'Summary' @{Item = '-NamingPrefix' } -Equals @{Value = $Prefix }
    New-Check 'summary-no-failed-groups' 'Summary sheet reports no failed groups' 'Summary' @{Item = 'Failed groups' } -Equals @{Value = 'None' }
    New-Check 'finding-roleassignable-unused' "Findings: GROUP-ROLEASSIGNABLE-UNUSED (Low) for '$Prefix Role Assignable No Roles'" 'Findings' @{
        CheckId = 'GROUP-ROLEASSIGNABLE-UNUSED'
        Object  = "$Prefix Role Assignable No Roles"
    } -Equals @{ Severity = 'Low' }
    New-Check 'entra-roleassignable-unused' "'$Prefix Role Assignable No Roles' is flagged on the entra groups sheet" 'entra groups' @{
        'Group name' = "$Prefix Role Assignable No Roles"
    } -Equals @{ 'Role assignable' = 'Yes' } -Contains @{ issues = 'holds no Entra or Azure role' }
    New-Check 'finding-azure-privileged-not-roleassignable' "Findings: AZ-GROUP-NOT-ROLEASSIGNABLE (Medium) for '$Prefix Azure Privileged Contributor'" 'Findings' @{
        CheckId = 'AZ-GROUP-NOT-ROLEASSIGNABLE'
        Object  = "$Prefix Azure Privileged Contributor"
    } -Equals @{ Severity = 'Medium' } -Contains @{ Detail = 'Contributor @' }
    New-Check 'finding-roleassignable-azure-not-flagged' 'A role-assignable group that holds Entra and Azure roles is not flagged as unused' 'Findings' @{
        CheckId = 'GROUP-ROLEASSIGNABLE-UNUSED'
        Object  = "$Prefix Azure Plus Entra Role Assignable"
    } -Absent
    New-Check 'finding-breakglass-missing' "Findings: ADMIN-BREAKGLASS-MISSING for $breakGlassTestUpn (not found)" 'Findings' @{
        CheckId = 'ADMIN-BREAKGLASS-MISSING'
        Object  = $breakGlassTestUpn
    } -Equals @{ Severity = 'Medium' } -Contains @{ Detail = 'not found' }
    New-Check 'summary-breakglass' 'Summary sheet lists the break-glass account and its status' 'Summary' @{ Item = 'Break-glass accounts' } -Contains @{
        Value = "$breakGlassTestUpn (not found)"
    }
    New-Check 'finding-admin-guest' $(if ($ResolvedGuestUpn) { "Findings: ADMIN-GUEST for $ResolvedGuestUpn" } else { 'Findings: ADMIN-GUEST for any guest admin (pass -GuestUpn to seed one)' }) 'Findings' $(if ($ResolvedGuestUpn) {
            @{ CheckId = 'ADMIN-GUEST'; Object = $ResolvedGuestUpn }
        } else {
            @{ CheckId = 'ADMIN-GUEST' }
        }) -Contains @{ Detail = 'Guest or external account' } -Optional:(-not $ResolvedGuestUpn)
    New-Check 'finding-breakglass-count' 'Findings: ADMIN-BREAKGLASS-COUNT (Medium): none of the 2 expected break-glass accounts is usable' 'Findings' @{
        CheckId = 'ADMIN-BREAKGLASS-COUNT'
        Object  = 'Break-glass accounts'
    } -Equals @{ Severity = 'Medium' } -Contains @{ Detail = '0 of the 2' }
    New-Check 'role-approvers' "'$Tier0TestRole' lists the signed-in account ($meId) as approver" 'PIM Role Configurations' @{ RoleName = $Tier0TestRole } -Contains @{ Approvers = $meId } -Optional:(-not $approver)
    New-Check 'finding-tier0-notifications' "Findings: TIER0-PIM-NOTIFICATIONS (Medium) for '$Tier0TestRole' (populate sets no explicit recipients)" 'Findings' @{
        CheckId = 'TIER0-PIM-NOTIFICATIONS'
        Object  = $Tier0TestRole
    } -Equals @{ Severity = 'Medium' } -Contains @{ Detail = 'Notification_Admin_EndUser_Assignment' }
    New-Check 'finding-group-nested' "Findings: GROUP-NESTED (Medium) for '$Prefix Azure Subscription Reader', naming '$Prefix Nested Child'" 'Findings' @{
        CheckId = 'GROUP-NESTED'
        Object  = "$Prefix Azure Subscription Reader"
    } -Equals @{ Severity = 'Medium' } -Contains @{ Detail = "$Prefix Nested Child" }
    New-Check 'azure-nested-column' "azure groups lists '$Prefix Nested Child' under Nested groups for '$Prefix Azure Subscription Reader'" 'azure groups' @{
        'Group name' = "$Prefix Azure Subscription Reader"
    } -Contains @{ 'Nested groups' = "$Prefix Nested Child" }
    New-Check 'role-ms-privileged' 'Global Administrator is marked Microsoft privileged' 'PIM Role Configurations' @{ RoleName = 'Global Administrator' } -Equals @{ 'Microsoft privileged' = 'Yes' }
    New-Check 'summary-ga-count' 'Summary sheet records the Global Administrator count' 'Summary' @{ Item = 'Global Administrators (distinct users)' } -NotContains @{ Value = 'Unknown' }
    New-Check 'finding-references' 'Findings: ADMIN-BREAKGLASS-MISSING references CIS 1.1.2' 'Findings' @{
        CheckId = 'ADMIN-BREAKGLASS-MISSING'
        Object  = $breakGlassTestUpn
    } -Contains @{ References = 'CIS 1.1.2' }
    New-Check 'admin-phishing-resistant' "$u1 has no phishing-resistant method registered" 'inactive admins' @{ UserAccount = $u1 } -Equals @{ 'Phishing-resistant MFA' = 'No' }
    New-Check 'finding-admin-no-mfa' "Findings: ADMIN-NO-MFA for $u1 (no MFA method registered)" 'Findings' @{
        CheckId = 'ADMIN-NO-MFA'
        Object  = $u1
    }
    New-Check 'finding-admin-no-entra-p2' "Findings: ADMIN-NO-ENTRA-P2 for $u1 (no enabled P2 service plan)" 'Findings' @{
        CheckId = 'ADMIN-NO-ENTRA-P2'
        Object  = $u1
    } -Equals @{ Severity = 'Medium' } -Contains @{
        Detail     = 'Microsoft Entra ID P2 service plan'
        References = 'MT.1012'
    }
    New-Check 'finding-no-phishing-resistant-not-doubled' "Findings: no ADMIN-NO-PHISHING-RESISTANT for $u1, which already has ADMIN-NO-MFA" 'Findings' @{
        CheckId = 'ADMIN-NO-PHISHING-RESISTANT'
        Object  = $u1
    } -Absent
    New-Check 'summary-auth-methods' 'Summary sheet records that authentication methods were read' 'Summary' @{ Item = 'Authentication methods' } -Contains @{ Value = 'read for' }
    New-Check 'workload-identities-sheet' 'The Workload Identities sheet exists' 'Workload Identities' @{}
    New-Check 'summary-workload-rows' 'Summary sheet counts the Workload Identities rows' 'Summary' @{ Item = 'Rows: Workload Identities' }
    New-Check 'finding-user-direct-active-permanent' "Findings: ENTRA-USER-DIRECT-ACTIVE (High) for $u1 (direct permanent active Global Reader)" 'Findings' @{
        CheckId = 'ENTRA-USER-DIRECT-ACTIVE'
        Object  = $u1
    } -Equals @{ Severity = 'High' } -Contains @{ Detail = @('ACTIVE (permanent)', 'role:Global Reader') }
    New-Check 'finding-user-direct-active-timebound' "Findings: ENTRA-USER-DIRECT-ACTIVE (Medium) for $u2 (direct time-bound active Security Reader)" 'Findings' @{
        CheckId = 'ENTRA-USER-DIRECT-ACTIVE'
        Object  = $u2
    } -Equals @{ Severity = 'Medium' } -Contains @{ Detail = @('ACTIVE (time-bound', 'role:Security Reader') }
    New-Check 'role-reports-reader-eligible' "Reports Reader lists $u2 as a direct eligible assignment" 'PIM Role Configurations' @{ RoleName = 'Reports Reader' } -Contains @{ EligibleAssignments = "$u2 [direct assigned]" }
    New-Check 'service-account-listed' "$serviceUpn stays on the admin sheets with -ServiceAccountPrefix 'svc'" 'inactive admins' @{ UserAccount = $serviceUpn }
    New-Check 'finding-service-account-excluded' "Findings: no ENTRA-USER-DIRECT-ACTIVE for $serviceUpn (-ServiceAccountPrefix 'svc')" 'Findings' @{
        CheckId = 'ENTRA-USER-DIRECT-ACTIVE'
        Object  = $serviceUpn
    } -Absent
    New-Check 'finding-group-active-no-pimgroups' "Findings: ENTRA-GROUP-ACTIVE-NO-PIMGROUPS (High) for '$($GroupNames.ActiveRoleNoPim)' (permanent active Global Reader, no PIM for Groups)" 'Findings' @{
        CheckId = 'ENTRA-GROUP-ACTIVE-NO-PIMGROUPS'
        Object  = $GroupNames.ActiveRoleNoPim
    } -Equals @{ Severity = 'High' } -Contains @{ Detail = 'Global Reader' }
    New-Check 'summary-service-prefix' "Summary sheet records -ServiceAccountPrefix 'svc'" 'Summary' @{ Item = '-ServiceAccountPrefix' } -Equals @{ Value = 'svc' }
    New-Check 'access-package' "After the manual step: $u1 shows '[Access Package: $Prefix Access Package]' under Prefix groups (no role)" 'inactive admins' @{UserAccount = $u1 } -Contains @{
        'Prefix groups (no role)' = "[Access Package: $Prefix Access Package]"
    } -Optional
)
if (-not $RunAzure) {
    $checks = @($checks | Where-Object {
        $_.id -notmatch 'azure' -and $_.id -notin @('summary-root-scope', 'pim-groups-split', 'finding-group-nested')
    })
}
[ordered]@{
    generatedBy   = "$ScriptName v$ScriptVersion"
    generatedAt   = (Get-Date).ToString('o')
    reportCommand = $reportCommand
    checks        = $checks
} | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ExpectedResultsPath -Encoding utf8
Write-Host "`nExpected results: $($checks.Count) checks written to $ExpectedResultsPath" -ForegroundColor Cyan
$checks | ForEach-Object {
    Write-Host "  - [$($_.id)] $($_.description)$(if ($_.optional) {' (optional)'})"
}
Write-Host "Next: $reportCommand  then  pwsh -NoProfile -File '.\development\Test-AuditReport.ps1'" -ForegroundColor Cyan
$stepGroups = @($script:stepMessages | Group-Object {
        $s = ($_ -split ': ', 2)[-1]
        if ($s -like 'failed*') { 'failed' } elseif ($s -like 'already*') { 'unchanged' } elseif ($s -like 'skipped*') { 'skipped' } else { 'changed' }
    } | Sort-Object Name)
$failedSteps = @($script:stepMessages | Where-Object { ($_ -split ': ', 2)[-1] -like 'failed*' })
Write-Host "`nStep summary: $(($stepGroups|ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ')" -ForegroundColor $(if ($failedSteps.Count) { 'Yellow' } else { 'Green' })
foreach ($f in $failedSteps) { Write-Host "  - $f" -ForegroundColor Yellow }
if ($RunAzure) {
    Write-Host "Done. Test resource group: $ResourceGroupName. No app registration or certificate was created." -ForegroundColor Green
} else {
    Write-Host 'Done. Azure test cases were skipped because -SubscriptionId was not supplied. No app registration or certificate was created.' -ForegroundColor Green
}
$script:PopulateState.status = if ($failedSteps.Count) { 'populateFailed' } else { 'populated' }
Save-PopulateState
if ($failedSteps.Count) { exit 1 }
