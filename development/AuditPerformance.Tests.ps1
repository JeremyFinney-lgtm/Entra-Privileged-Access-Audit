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
$testSp = @{ id = 'sp1'; appId = '11111111-1111-1111-1111-111111111111'; displayName = 'Workload'; appOwnerOrganizationId = 'external'; servicePrincipalType = 'Application'; createdDateTime = [datetime]::UtcNow.AddDays(-180) }
$caSp = @{ id = '22222222-2222-2222-2222-222222222222'; appId = '33333333-3333-3333-3333-333333333333'; displayName = 'CA only' }
$testPolicy = @{ id = 'ca'; displayName = 'Policy'; state = 'enabled'; conditions = @{
        users = @{ includeGroups = @('group2', 'group3'); excludeGroups = @('group1') }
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
function Get-AzManagementGroup {
    $calls.Add('Get-AzManagementGroup')
    if ($FailManagementGroups) { throw '403 Forbidden' }
}
function Get-AzSubscription {
    $calls.Add('Get-AzSubscription')
    @{ Id = 'subscription'; State = 'Enabled' }
}
function Get-AzRoleDefinition {
    @{ Id = 'az'; Name = 'Owner' }
    @{ Id = 'denied'; Name = 'Reader' }
}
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
                           signInActivity = @{ lastSuccessfulSignInDateTime = [datetime]::UtcNow }
                           assignedPlans = @(
                               if ($n -eq 1) {
                                   @{ servicePlanId = 'eec0eb4f-6444-4f95-aba0-50c24d67f998'; capabilityStatus = 'Enabled'; service = 'AADPremiumService' }
                                   @{ servicePlanId = '9aaf7827-d63c-4b61-89c3-182f06f82e5c'; capabilityStatus = 'Enabled'; service = 'exchange' }
                               }
                               elseif ($n -eq 3) {
                                   @{ servicePlanId = 'eec0eb4f-6444-4f95-aba0-50c24d67f998'; capabilityStatus = 'Deleted'; service = 'AADPremiumService' }
                                   @{ servicePlanId = '9aaf7827-d63c-4b61-89c3-182f06f82e5c'; capabilityStatus = 'Deleted'; service = 'exchange' }
                               }
                           ) }
                    }) }
        }
        '/userRegistrationDetails$' {
            return @{ value = @(
                @{ id = 'user1'; userType = 'Member'; isMfaCapable = $true; methodsRegistered = @('fido2') }
                @{ id = 'user4'; userType = 'Member'; isMfaCapable = $false; methodsRegistered = @() }
            ) }
        }
        '/groups/group1\?' { return @{ id = 'group1'; displayName = 'Test Role'; groupTypes = @(); isAssignableToRole = $true } }
        '/groups/group2\?' { return @{ id = 'group2'; displayName = 'Test Prefix'; groupTypes = @(); isAssignableToRole = $false; isManagementRestricted = $false } }
        '/groups/group3\?' { return @{ id = 'group3'; displayName = 'Test Dynamic'; groupTypes = @('DynamicMembership'); isAssignableToRole = $false; isManagementRestricted = $true } }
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
        '/policies/roleManagementPolicyAssignments.*group1' {
            return @{ value = @(@{ roleDefinitionId = 'member'; policyId = 'policy-group1' }) }
        }
        '/policies/roleManagementPolicies/policy-group1/rules' {
            return @{ value = @(
                @{ id = 'Expiration_EndUser_Assignment'; maximumDuration = 'PT4H' }
                @{ id = 'Enablement_EndUser_Assignment'; enabledRules = @('Justification') }
            ) }
        }
        '/accessPackages/package' { return @{ resourceRoleScopes = @(@{ scope = @{ originSystem = 'AadGroup'; originId = 'group1' } }) } }
        'servicePrincipals\(appId=' { return @{ id = 'graph'; appRoles = @() } }
        '/reports/servicePrincipalSignInActivities' {
            return @{ value = @(@{
                    appId = $testSp.appId
                    lastSignInActivity = @{ lastSignInDateTime = [datetime]::UtcNow.AddDays(-120) }
                }) }
        }
        '/servicePrincipals\?.*filter=id.*22222222' { return @{ value = @($caSp) } }
        '/servicePrincipals\?.*filter=id' { return @{ value = @($testSp) } }
        '/servicePrincipals\?.*appOwnerOrganizationId eq f8cdef31' {
            return @{ value = @(@{ id = 'ms'; appId = 'msapp'; displayName = 'First party'; appOwnerOrganizationId = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'; passwordCredentials = @(@{ endDateTime = '2099-01-01' }) }) }
        }
        '/conditionalAccess/policies' { return @{ value = @(if (-not $FailContinuation) { $testPolicy }) } }
        '/directoryObjects/getByIds' { return @{ value = @(@{ id = 'group4'; '@odata.type' = '#microsoft.graph.group' }) } }
        '/groups/group4\?' { return @{ id = 'group4'; displayName = 'Azure'; groupTypes = @(); isAssignableToRole = $false; isManagementRestricted = $false } }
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
        if ($url -match '/reports/servicePrincipalSignInActivities' -and $FailWorkloadSignIn) {
            $calls.Add($url)
            @{ id = $request.id; status = 403; headers = @{}; body = @{ error = @{ code = 'Authorization_RequestDenied' } } }
        } elseif ($url -match '/groups/group2/transitiveMembers' -and -not $calls.Contains($url)) {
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
    param(
        [bool]$Export,
        [switch]$FailContinuation,
        [switch]$FailWorkloadSignIn,
        [switch]$LimitAzure,
        [switch]$FailManagementGroups
    )
    function Invoke-RestMethod {
        param($Uri)
        $calls.Add($Uri)
        if ($Uri -match '/root-next$') { return @{ value = @() } }
        if ($Uri -like '*/providers/Microsoft.Authorization/roleAssignments?*' -and $Uri -notmatch '/subscriptions/') {
            return @{ value = @(); nextLink = 'https://management.azure.com/root-next' }
        }
        if ($Uri -match '/subscriptions/subscription/providers/.*/roleAssignments\?') {
            return @{ value = @(
                @{ id = 'permanent-group1'; properties = @{ principalId = 'group1'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription' } }
                @{ id = 'activated-group1'; properties = @{ principalId = 'group1'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription' } }
                @{ id = 'activated-group2'; properties = @{ principalId = 'group2'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription' } }
                @{ id = 'permanent-group4'; properties = @{ principalId = 'group4'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription' } }
            ) }
        }
        if ($Uri -match '/roleAssignmentScheduleInstances\?') {
            return @{ value = @(
                @{ id = 'active-group1'; properties = @{
                    principalId = 'group1'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription'
                    assignmentType = 'Activated'; originRoleAssignmentId = 'activated-group1'
                    status = 'Provisioned'; startDateTime = ([datetime]::UtcNow.AddHours(-1)); endDateTime = ([datetime]::UtcNow.AddHours(1))
                } }
                @{ id = 'active-group2'; properties = @{
                    principalId = 'group2'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription'
                    assignmentType = 'Activated'; originRoleAssignmentId = 'activated-group2'
                    status = 'Accepted'; startDateTime = ([datetime]::UtcNow.AddHours(-1)); endDateTime = ([datetime]::UtcNow.AddHours(1))
                } }
                @{ id = 'pending-group4'; properties = @{
                    principalId = 'group4'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription'
                    assignmentType = 'Assigned'; status = 'PendingApproval'
                    startDateTime = ([datetime]::UtcNow.AddHours(-1)); endDateTime = ([datetime]::UtcNow.AddHours(1))
                } }
                @{ id = 'pending-group2'; properties = @{
                    principalId = 'group2'; roleDefinitionId = 'denied'; scope = '/subscriptions/subscription'
                    assignmentType = 'Assigned'; status = 'PendingApproval'
                    startDateTime = ([datetime]::UtcNow.AddHours(-1)); endDateTime = ([datetime]::UtcNow.AddHours(1))
                } }
            ) }
        }
        if ($Uri -match '/roleEligibilityScheduleInstances\?') {
            return @{ value = @(
                @{ id = 'future-group2'; properties = @{
                    principalId = 'group2'; roleDefinitionId = 'denied'; scope = '/subscriptions/subscription'
                    status = 'Provisioned'; startDateTime = ([datetime]::UtcNow.AddHours(1)); endDateTime = ([datetime]::UtcNow.AddDays(1))
                } }
                @{ id = 'expired-group3'; properties = @{
                    principalId = 'group3'; roleDefinitionId = 'az'; scope = '/subscriptions/subscription'
                    status = 'Provisioned'; startDateTime = ([datetime]::UtcNow.AddDays(-2)); endDateTime = ([datetime]::UtcNow.AddHours(-1))
                } }
            ) }
        }
        @{ value = @() }
    }
    $calls = [Collections.Generic.List[string]]::new()
    $folder = [IO.Directory]::CreateTempSubdirectory('audit-test-').FullName
    $book = Join-Path $folder 'audit.xlsx'
    $json = Join-Path $folder 'ca-offline-export.json'
    try {
        $auditError = $null
        try {
            $auditParams = @{
                OutputPath = $book
                NamingPrefix = 'Test'
                PerformanceDiagnostics = $Export
                ExportConditionalAccess = $Export
            }
            if ($LimitAzure) { $auditParams.AzureSubscriptionId = 'subscription' }
            & $audit @auditParams
        } catch {
            $auditError = $_
        }
        if ($FailContinuation -or $FailManagementGroups -or $FailWorkloadSignIn) {
            Assert-True ($null -ne $auditError) 'Incomplete audit returned success.'
        } else {
            Assert-True ($null -eq $auditError) "Audit failed: $($auditError.Exception.Message)"
        }
        Assert-True ($script:groupPimEligibleGroupMap.ContainsKey('group1') -and $script:groupPimEligibleGroupMap['group1'].Contains('group2')) 'Nested PIM-eligible group principal was not captured.'
        $sheets = @(Get-ExcelSheetInfo -Path $book)
        Assert-True ($sheets.Count -eq (12 + [int]$Export)) 'Unexpected worksheet count.'
        Assert-True ((Test-Path -LiteralPath $json) -eq $Export) 'Offline export was not opt-in.'
        Assert-True (@($calls -eq 'FullInventory').Count -eq [int]$Export) 'Unexpected full service principal inventory.'
        Assert-True (@($calls -match '/root-next$').Count -eq 1) 'Root assignment continuation was not followed.'
        Assert-True (@($calls -eq 'Get-AzManagementGroup').Count -eq [int](-not $LimitAzure)) 'Management groups were outside the requested Azure scope.'
        Assert-True (@($calls -eq 'Get-AzSubscription').Count -eq [int](-not $LimitAzure)) 'Subscription enumeration did not follow the requested scope.'
        Assert-True (@(Get-ChildItem -LiteralPath $folder -Force | Where-Object Name -like '*.tmp*').Count -eq 0) 'Temporary export files were not cleaned.'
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
        if ($FailManagementGroups) {
            Assert-True (($summary | Where-Object Item -eq 'Collection errors').Value -like '*Management group enumeration failed*') 'Management-group failure was hidden.'
            return
        }
        if ($FailWorkloadSignIn) {
            Assert-True (($summary | Where-Object Item -eq 'Collection errors').Value -like '*Service principal sign-in activity*') 'Sign-in activity failure was hidden.'
            $workload = Import-Excel $book -WorksheetName 'Workload Identities'
            Assert-True ($workload.'Last sign-in' -eq 'Unknown') 'Denied sign-in data was treated as a successful result.'
            Assert-True (-not (Import-Excel $book -WorksheetName 'Findings' | Where-Object CheckId -eq 'SP-PRIVILEGED-INACTIVE')) 'Denied sign-in data raised an inactivity finding.'
            return
        }
        Assert-True (($summary | Where-Object Item -eq 'Collection errors').Value -eq 'None') 'Collector failure.'
        Assert-True ($rows.Count -eq 3 -and ($rows | Where-Object 'Group ID' -eq 'group2').'Members (UPNs)' -eq 'user2@example.invalid') 'Prefix coverage lost.'
        Assert-True (($rows | Where-Object 'Group ID' -eq 'group1').'Eligible owners (UPNs)' -eq 'user2@example.invalid') 'Eligible owner not resolved.'
        $admins = @(Import-Excel $book -WorksheetName 'active admins')
        Assert-True ($admins.Count -eq 3 -and $admins.UserAccount -contains 'user3@example.invalid') 'PIM membership or bulk sign-in missing.'
        $admin = $admins | Where-Object UserAccount -eq 'user1@example.invalid'
        Assert-True ($admin.'Role-granting groups' -match 'Test Package' -and $admin.'Methods registered' -eq 'fido2') 'Missing account enrichment.'
        $findings = @(Import-Excel $book -WorksheetName 'Findings')
        Assert-True (($findings | Where-Object CheckId -eq 'ADMIN-LICENSED' | Where-Object Object -eq 'user1@example.invalid').Count -eq 1) 'Enabled mailbox was not reported.'
        Assert-True (($findings | Where-Object CheckId -eq 'ADMIN-LICENSED' | Where-Object Object -eq 'user3@example.invalid').Count -eq 0) 'Deleted mailbox plan was reported as enabled.'
        Assert-True (($findings | Where-Object CheckId -eq 'ADMIN-NO-ENTRA-P2' | Where-Object Object -eq 'user1@example.invalid').Count -eq 0) 'Enabled P2 was reported as missing.'
        Assert-True (($findings | Where-Object CheckId -eq 'ADMIN-NO-ENTRA-P2' | Where-Object Object -eq 'user3@example.invalid').Count -eq 1) 'Missing P2 was not reported.'
        Assert-True ((Import-Excel $book -WorksheetName 'No MFA').UserAccount -eq 'user4@example.invalid') 'Missing No MFA account.'
        Assert-True ((Import-Excel $book -WorksheetName 'Workload Identities').'Object ID' -eq 'sp1') 'Lost group-derived service principal.'
        $workload = Import-Excel $book -WorksheetName 'Workload Identities'
        Assert-True ($workload.'Last sign-in' -eq (Get-Date).ToUniversalTime().AddDays(-120).ToString('yyyy-MM-dd')) 'Missing workload sign-in activity.'
        Assert-True (($findings | Where-Object CheckId -eq 'SP-PRIVILEGED-INACTIVE' | Where-Object Object -eq 'Workload').Count -eq 1) 'Inactive privileged service principal was not reported.'
        Assert-True (($findings | Where-Object CheckId -eq 'GROUP-CA-NOT-PROTECTED' | Where-Object Object -eq 'Test Prefix').Count -eq 1) 'Unprotected Conditional Access group was not reported.'
        Assert-True (($findings | Where-Object CheckId -eq 'GROUP-CA-NOT-PROTECTED' | Where-Object Object -eq 'Test Dynamic').Count -eq 0) 'RMAU-protected Conditional Access group was reported.'
        $tier0ProtectionFindings = @($findings | Where-Object CheckId -eq 'GROUP-TIER0-NOT-PROTECTED')
        Assert-True (($tier0ProtectionFindings | Where-Object Object -eq 'Test Prefix').Count -eq 1) "Unprotected PIM-eligible membership group was not reported. Actual: $(($tier0ProtectionFindings | Select-Object Object, Detail | ConvertTo-Json -Compress))"
        Assert-True (($findings | Where-Object CheckId -eq 'GROUP-TIER0-NOT-PROTECTED' | Where-Object Object -eq 'Test Role').Count -eq 0) 'Role-assignable Tier 0 group was reported as unprotected.'
        Assert-True (($findings | Where-Object CheckId -eq 'GROUP-TIER0-NOT-PROTECTED' | Where-Object Object -eq 'Azure').Count -eq 1) 'Unprotected Azure Tier 0 group was not reported.'
        Assert-True ((Import-Excel $book -WorksheetName 'Findings').CheckId -contains 'SP-FIRSTPARTY-CREDENTIAL') 'Missed first-party credential outside workload scope.'
        $azureGroups = @(Import-Excel $book -WorksheetName 'azure groups')
        $azureRoleGroup = $azureGroups | Where-Object 'Group ID' -eq 'group1'
        Assert-True ($azureRoleGroup.'Permanent Azure roles (role @ scope)' -match 'Owner') 'Permanent assignment was lost beside an activated assignment.'
        $activeOnlyGroup = $azureGroups | Where-Object 'Group ID' -eq 'group2'
        Assert-True ($activeOnlyGroup -and -not $activeOnlyGroup.'Permanent Azure roles (role @ scope)' -and $activeOnlyGroup.issues -notlike '*membership is permanent*') 'Activated PIM access was reported as standing Azure access.'
        Assert-True ($activeOnlyGroup.'Active Azure roles - PIM (role @ scope)' -notlike '*Reader*' -and $activeOnlyGroup.'Eligible Azure roles - PIM (role @ scope)' -notlike '*Reader*') 'Pending or future Azure schedules were treated as current.'
        Assert-True (@($azureGroups | Where-Object 'Group ID' -eq 'group3').Count -eq 0) 'Future or expired Azure schedules were treated as current.'
        $ca = Import-Excel $book -WorksheetName 'Conditional Access'
        Assert-True ($ca.IncludeApps -eq 'Workload' -and $ca.IncludeServicePrincipals -eq 'CA only') 'CA application or service principal unresolved.'
        Assert-True (@($calls -match '22222222.*keyCredentials').Count -eq 0) 'Credential data requested for a CA-only app.'
        Assert-True (@($calls -match '/groups/group1/transitiveMembers').Count -eq 1) 'Membership repeated for Azure, CA, retry or export.'
        Assert-True (@($calls -match '/groups/group2/transitiveMembers').Count -eq 2) 'Throttled item was not retried.'
        Assert-True (@($calls -match '/eligibilitySchedules.*group1').Count -eq 1) 'Eligibility schedule repeated.'
        Assert-True (@($calls -match '/directoryObjects/getByIds$').Count -eq 1) 'Unknown Azure principal was not resolved in bulk.'
        Assert-True (@($calls -match 'Schedules.*group3|/userRegistrationDetails/').Count -eq 0) 'Unnecessary dynamic PIM or per-user registration lookup.'
        Assert-True (@($calls -match '/users\?.*signInActivity.*\$top=999').Count -eq 1) 'Bulk sign-in query changed.'
        $excelPackage = Open-ExcelPackage -Path $book
        try {
            foreach ($worksheet in @($excelPackage.Workbook.Worksheets)) {
                for ($columnIndex = 1; $columnIndex -le $worksheet.Dimension.Columns; $columnIndex++) {
                    $hasData = $false
                    for ($rowIndex = 2; $rowIndex -le $worksheet.Dimension.Rows; $rowIndex++) {
                        $value = $worksheet.Cells[$rowIndex, $columnIndex].Value
                        if ($null -ne $value -and -not ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
                            $hasData = $true
                            break
                        }
                    }
                    if (-not $hasData) {
                        Assert-True $worksheet.Column($columnIndex).Hidden "Empty column $columnIndex is visible on $($worksheet.Name)."
                    }
                }
            }
        } finally {
            Close-ExcelPackage -ExcelPackage $excelPackage -NoSave
        }
    } finally {
        foreach ($path in $book, $json) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } }
        Remove-Item -LiteralPath $folder
    }
}
Invoke-TestRun $false
Invoke-TestRun $true
Invoke-TestRun $false -LimitAzure
Invoke-TestRun $false -FailContinuation
Invoke-TestRun $false -FailWorkloadSignIn
Invoke-TestRun $false -FailManagementGroups
Write-Host 'Audit performance tests passed.'
