#requires -Version 7.6
#requires -Modules ImportExcel

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$source = Get-Content -LiteralPath (Join-Path (Split-Path $PSScriptRoot) 'Invoke-PrivilegedAccessAudit.ps1') -Raw
# Run the real collectors and workbook writer, but never install modules or sign in.
$start = $source.IndexOf('$GraphModules = @(')
$helpers = $source.IndexOf('# --- Reflection helpers')
$signIn = $source.IndexOf('# --- Graph connection')
$requests = $source.IndexOf('# --- Retry/backoff')
if ($start -lt 0 -or $helpers -le $start -or $signIn -le $helpers -or $requests -le $signIn) {
    throw 'Cannot isolate the audit from sign-in.'
}
$audit = [scriptblock]::Create($source.Substring(0, $start) + $source.Substring($helpers, $signIn - $helpers) + $source.Substring($requests))
$script:GraphModuleVersion = 'offline'
$ReportTenantId = 'tenant'
$ReportTenantName = $ReportAccount = 'Example'
$script:organization = @{ Id = $ReportTenantId; DisplayName = $ReportTenantName }
$testSp = @{ id = 'sp1'; appId = '11111111-1111-1111-1111-111111111111'; displayName = 'Workload'; appOwnerOrganizationId = 'external'; servicePrincipalType = 'Application' }
$caSp = @{ id = '22222222-2222-2222-2222-222222222222'; appId = '33333333-3333-3333-3333-333333333333'; displayName = 'CA only' }
$testPolicy = @{ id = 'ca'; displayName = 'Policy'; state = 'enabled'; conditions = @{
        users = @{ excludeGroups = @('group1') }
        applications = @{ includeApplications = @($testSp.appId) }
        clientApplications = @{ includeServicePrincipals = @($caSp.id) }
    } }
function Get-MgContext { @{ TenantId = $ReportTenantId } }
function Get-MgGroup {
    @{ id = 'group1'; displayName = 'Test Role'; groupTypes = @(); isAssignableToRole = $true }
    @{ id = 'group2'; displayName = 'Test Prefix'; groupTypes = @() }
    @{ id = 'group3'; displayName = 'Test Dynamic'; groupTypes = @('DynamicMembership') }
}
function Get-MgRoleManagementDirectoryRoleDefinition { @{ id = 'role'; displayName = 'Global Administrator' } }
function Get-MgRoleManagementDirectoryRoleAssignmentSchedule {
    @{ roleDefinitionId = 'role'; principalType = 'group'; principalId = 'group1'; principal = @{ displayName = 'Test Role' } }
}
function Get-MgRoleManagementDirectoryRoleEligibilitySchedule {}
function Get-MgPolicyRoleManagementPolicyAssignment {}
function Get-MgEntitlementManagementAssignment {
    @{ target = @{ objectId = 'user1' }; accessPackage = @{ id = 'package'; displayName = 'Test Package' } }
}
function Get-MgSubscribedSku {}
function Get-MgBetaIdentityConditionalAccessNamedLocation {}
function Get-MgBetaIdentityConditionalAccessPolicy { [pscustomobject]@{ Id = 'ca'; Conditions = @{ Users = $null } } }
function Get-MgBetaPolicyAuthenticationStrengthPolicy {}
function Get-MgServicePrincipal { $calls.Add('FullInventory'); $testSp; $caSp }
function Get-AzContext { @{ Tenant = @{ Id = $ReportTenantId }; Account = @{ Id = $ReportAccount } } }
function Get-AzAccessToken { @{ Token = 'offline' } }
function Update-AzConfig {}
function Get-AzManagementGroup {}
function Get-AzSubscription { @{ Id = 'subscription'; State = 'Enabled' } }
function Get-AzRoleDefinition { @{ Id = 'az'; Name = 'Owner' } }
function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
function Get-TestResponse {
    param([string]$Url)
    $calls.Add($Url)
    switch -Regex ($Url) {
        '/users\?' {
            return @{ value = @(foreach ($n in 1..4) {
                        @{ id = "user$n"; userPrincipalName = "user$n@example.invalid"; accountEnabled = $true
                           signInActivity = @{ lastSuccessfulSignInDateTime = [datetime]::UtcNow } }
                    }) }
        }
        '/userRegistrationDetails$' {
            return @{ value = @(
                @{ id = 'user1'; userType = 'Member'; isMfaCapable = $true; methodsRegistered = @('fido2') }
                @{ id = 'user4'; userType = 'Member'; isMfaCapable = $false; methodsRegistered = @() }
            ) }
        }
        '/groups/group1\?' { return @{ id = 'group1'; displayName = 'Test Role'; groupTypes = @(); isAssignableToRole = $true } }
        '/groups/group1/transitiveMembers' {
            return @{ value = @(@{ id = 'user1'; '@odata.type' = '#microsoft.graph.user' }); '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/next' }
        }
        '/next$' {
            if ($FailContinuation) { throw '403 Forbidden' }
            return @{ value = @(@{ id = 'sp1'; '@odata.type' = '#microsoft.graph.servicePrincipal' }) }
        }
        '/groups/group2/transitiveMembers' { return @{ value = @(@{ id = 'user2'; '@odata.type' = '#microsoft.graph.user' }) } }
        '/eligibilitySchedules.*group1' {
            return @{ value = @(
                @{ accessId = 'member'; principalId = 'user3' }
                @{ accessId = 'owner'; principalId = 'user2' }
                @{ accessId = 'member'; principalId = 'group2'; principal = @{ '@odata.type' = '#microsoft.graph.group' } }
            ) }
        }
        '/accessPackages/package' { return @{ resourceRoleScopes = @(@{ scope = @{ originSystem = 'AadGroup'; originId = 'group1' } }) } }
        'servicePrincipals\(appId=' { return @{ id = 'graph'; appRoles = @() } }
        '/servicePrincipals\?.*filter=id.*22222222' { return @{ value = @($caSp) } }
        '/servicePrincipals\?.*filter=id' { return @{ value = @($testSp) } }
        '/servicePrincipals\?.*appOwnerOrganizationId eq f8cdef31' {
            return @{ value = @(@{ id = 'ms'; appId = 'msapp'; displayName = 'First party'; appOwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'; passwordCredentials = @(@{ endDateTime = '2099-01-01' }) }) }
        }
        '/conditionalAccess/policies' { return @{ value = @(if (-not $FailContinuation) { $testPolicy }) } }
        '/directoryObjects/getByIds' { return @{ value = @(@{ id = 'group4'; '@odata.type' = '#microsoft.graph.group' }) } }
        '/groups/group4\?' { return @{ id = 'group4'; displayName = 'Azure'; groupTypes = @() } }
        '/manager\?' { return @{ mail = 'manager@example.invalid' } }
        default { return @{ value = @() } }
    }
}
function Invoke-MgGraphRequest {
    param($Method, $Uri, $Body, $Headers)
    if ($Uri -match 'appOwnerOrganizationId eq' -and ($Uri -notmatch '\$count=true' -or $Headers.ConsistencyLevel -ne 'eventual')) {
        throw 'BadRequest (Bad Request): appOwnerOrganizationId filters require an advanced query.'
    }
    if ($Uri -notmatch '/\$batch$') { return Get-TestResponse $Uri }
    $batch = (ConvertFrom-Json $Body -AsHashtable).requests
    if ($batch.Count -gt 20) { throw 'Oversized batch' }
    $items = foreach ($request in $batch) {
        $url = $request.url
        if ($url -match '/groups/group2/transitiveMembers' -and -not $calls.Contains($url)) {
            $calls.Add($url)
            @{ id = $request.id; status = 429; headers = @{ 'Retry-After' = '0' }; body = @{} }
        } else {
            @{ id = $request.id; status = 200; body = Get-TestResponse $url }
        }
    }
    @{ responses = @($items) }
}
function Invoke-TestRun {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Local mock prevents ARM access.')]
    param([bool]$Export, [switch]$FailContinuation)
    function Invoke-RestMethod {
        param($Uri)
        if ($Uri -match '/subscriptions/subscription/.*/roleAssignments\?') {
            return @{ value = @(foreach ($id in 'group1','group4') {
                        @{ id = $id; properties = @{ principalId = $id; roleDefinitionId = 'az'; scope = '/subscriptions/subscription' } }
                    }) }
        }
        @{ value = @() }
    }
    $calls = [Collections.Generic.List[string]]::new()
    $folder = [IO.Directory]::CreateTempSubdirectory('audit-test-').FullName
    $book = Join-Path $folder 'audit.xlsx'
    $json = Join-Path $folder 'ca-offline-export.json'
    try {
        & $audit -OutputPath $book -NamingPrefix 'Test' -PerformanceDiagnostics:$Export -ExportConditionalAccess:$Export
        $sheets = @(Get-ExcelSheetInfo -Path $book)
        Assert-True ($sheets.Count -eq (12 + [int]$Export)) 'Unexpected worksheet count.'
        Assert-True ((Test-Path -LiteralPath $json) -eq $Export) 'Offline export was not opt-in.'
        Assert-True (@($calls -eq 'FullInventory').Count -eq [int]$Export) 'Unexpected full service principal inventory.'
        if ($Export) {
            $data = Get-Content -LiteralPath $json -Raw | ConvertFrom-Json
            Assert-True ($data.servicePrincipals.Count -eq 2 -and $data.servicePrincipals.appId -contains $testSp.appId -and $data.tenantId -eq 'tenant') 'Offline SP inventory missing.'
            $stats = Import-Excel $book -WorksheetName 'Performance' | Where-Object Phase -eq '2 - Group membership'
            Assert-True ($stats.Throttles -eq 1 -and $stats.Retries -eq 1) 'Incorrect retry diagnostics.'
        }
        $summary = Import-Excel $book -WorksheetName 'Summary'
        Assert-True (($summary | Where-Object Item -eq 'Graph module version').Value -eq $script:GraphModuleVersion) 'Wrong module version.'
        $rows = @(Import-Excel $book -WorksheetName 'entra groups')
        if ($FailContinuation) {
            Assert-True (($summary | Where-Object Item -eq 'Collection errors').Value -like 'INCOMPLETE*') 'Continuation failure hidden.'
            Assert-True (-not ($rows | Where-Object 'Group ID' -eq 'group1').'Members (UPNs)') 'First page shown as a complete result.'
            Assert-True (@($calls -match '/next$').Count -eq 1) 'Access denial retried.'
            Assert-True ((Import-Excel $book -WorksheetName 'Conditional Access').Notice -like 'No conditional*') 'Missing empty CA notice.'
            return
        }
        Assert-True (($summary | Where-Object Item -eq 'Collection errors').Value -eq 'None') 'Collector failure.'
        Assert-True ($rows.Count -eq 3 -and ($rows | Where-Object 'Group ID' -eq 'group2').'Members (UPNs)' -eq 'user2@example.invalid') 'Prefix coverage lost.'
        Assert-True (($rows | Where-Object 'Group ID' -eq 'group1').'Eligible owners (UPNs)' -eq 'user2@example.invalid') 'Eligible owner not resolved.'
        $admins = @(Import-Excel $book -WorksheetName 'active admins')
        Assert-True ($admins.Count -eq 2 -and $admins.UserAccount -contains 'user3@example.invalid') 'PIM membership or bulk sign-in missing.'
        $admin = $admins | Where-Object UserAccount -eq 'user1@example.invalid'
        Assert-True ($admin.'Role-granting groups' -match 'Test Package' -and $admin.'Methods registered' -eq 'fido2') 'Missing account enrichment.'
        Assert-True ((Import-Excel $book -WorksheetName 'No MFA').UserAccount -eq 'user4@example.invalid') 'Missing No MFA account.'
        Assert-True ((Import-Excel $book -WorksheetName 'Workload Identities').'Object ID' -eq 'sp1') 'Lost group-derived service principal.'
        Assert-True ((Import-Excel $book -WorksheetName 'Findings').CheckId -contains 'SP-FIRSTPARTY-CREDENTIAL') 'Missed first-party credential outside workload scope.'
        $ca = Import-Excel $book -WorksheetName 'Conditional Access'
        Assert-True ($ca.IncludeApps -eq 'Workload' -and $ca.IncludeServicePrincipals -eq 'CA only') 'CA application or service principal unresolved.'
        Assert-True (@($calls -match '22222222.*keyCredentials').Count -eq 0) 'Credential data requested for a CA-only app.'
        Assert-True (@($calls -match '/groups/group1/transitiveMembers').Count -eq 1) 'Membership repeated for Azure, CA, retry or export.'
        Assert-True (@($calls -match '/groups/group2/transitiveMembers').Count -eq 2) 'Throttled item was not retried.'
        Assert-True (@($calls -match '/eligibilitySchedules.*group1').Count -eq 1) 'Eligibility schedule repeated.'
        Assert-True (@($calls -match '/directoryObjects/getByIds$').Count -eq 1) 'Unknown Azure principal was not resolved in bulk.'
        Assert-True (@($calls -match '/users/user2/|Schedules.*group3|/userRegistrationDetails/').Count -eq 0) 'Unnecessary enrichment or dynamic PIM lookup.'
        Assert-True (@($calls -match '/users\?.*signInActivity.*\$top=999').Count -eq 1) 'Bulk sign-in query changed.'
    } finally {
        foreach ($path in $book, $json) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } }
        Remove-Item -LiteralPath $folder
    }
}
Invoke-TestRun $false
Invoke-TestRun $true
Invoke-TestRun $false -FailContinuation
Write-Host 'Audit performance tests passed.'
