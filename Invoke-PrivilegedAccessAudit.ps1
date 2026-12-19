<#
.SYNOPSIS
Audits privileged access in Microsoft Entra ID, Microsoft 365 and Azure, and exports the results to an Excel workbook.

.DESCRIPTION
Read-only audit of Entra ID roles and Privileged Identity Management (PIM), PIM for Groups, role-assignable groups, administrator
accounts, emergency-access (break-glass) accounts, authentication methods, Azure RBAC and PIM for Azure, workload identities and
Conditional Access. Each issue is written to the Findings sheet with a severity, remediation and framework references
(CIS Microsoft 365 Foundations Benchmark, Microsoft Zero Trust Assessment, Maester and CISA SCuBA).

A user is in scope through ANY of: (1) a direct active or eligible Entra role assignment; (2) transitive membership of a
role-assigned group; (3) eligible PIM-for-Groups membership of a role-assigned group; (4) a member account with no MFA registered.

Sheets: Findings; Summary; PIM Role Configurations; active and inactive admins (Entra role or privileged Azure role, split by recent
sign-in); Tier 0 role reduction; Entra groups; Azure groups; Azure Role Policies; Workload Identities; No MFA; Conditional Access.

With -ExportConditionalAccess the script also writes ca-offline-export.json beside the workbook.
Treat the workbook and the JSON file as sensitive tenant data.

Run in a fresh PowerShell 7 process (pwsh -NoProfile -File ...). See README.md for the required Graph permissions.

.PARAMETER NamingPrefix
Optional group display-name prefix. Groups whose name starts with it are added to the report with their transitive members.

.PARAMETER ServiceAccountPrefix
Optional UPN prefix that identifies service accounts. They stay in the report but do not raise direct active-assignment findings.

.PARAMETER AzureSubscriptionId
Optional subscription ID that limits the Azure sweep to one subscription. Empty (default) sweeps every management group and every
enabled subscription in the tenant.

.PARAMETER OutputPath
Optional workbook path. Default: .\PrivilegedAccessAudit_<tenant>_<yyyyMMdd-HHmm UTC>_v<version>.xlsx.

.PARAMETER ExportConditionalAccess
Also write ca-offline-export.json in the workbook folder, including the complete service principal inventory.

.PARAMETER PerformanceDiagnostics
Report phase timings, request statistics, retries, memory and slow groups on the console and a Performance worksheet.

.PARAMETER BreakGlassUpn
Optional emergency-access UPNs (array or comma-separated). Checked for existence, enabled state, CA exclusion and CIS 1.1.2; exempt
from ADMIN-CA-EXCLUDED, ADMIN-NO-MFA and ADMIN-INACTIVE.

.PARAMETER ClientId
Optional application (client) ID. With -TenantId and -CertificateThumbprint the report signs in to Graph and Azure as that app
registration, with no prompt. Without them it signs in interactively.

.PARAMETER TenantId
Directory (tenant) ID, for app sign-in.

.PARAMETER CertificateThumbprint
Thumbprint of the app's certificate (with private key) in Cert:\CurrentUser\My or Cert:\LocalMachine\My.

.EXAMPLE
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1

Interactive sign-in; sweeps all Azure management groups and subscriptions.

.EXAMPLE
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 -NamingPrefix 'PIM-' -ServiceAccountPrefix 'svc' -BreakGlassUpn 'bg1@contoso.onmicrosoft.com,bg2@contoso.onmicrosoft.com'

.EXAMPLE
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 -ClientId '<application-id>' -TenantId '<directory-id>' -CertificateThumbprint '<thumbprint>'

Unattended run as an app registration with a certificate.

.NOTES
See README.md for permissions, references and attribution, and CHANGELOG.md for version history.

.LINK
https://github.com/JeremyFinney-lgtm/Entra-Privileged-Access-Audit
#>
#requires -Version 7.6
[CmdletBinding()]
param(
    [string]$NamingPrefix,
    [string]$ServiceAccountPrefix,
    [string]$AzureSubscriptionId = '',
    [string]$OutputPath = '',
    [string[]]$BreakGlassUpn = @(),
    [string]$ClientId = '',
    [string]$TenantId = '',
    [string]$CertificateThumbprint = '',
    [switch]$ExportConditionalAccess,
    [switch]$PerformanceDiagnostics
)

# Required Microsoft Graph permissions. All are read-only.
# Directory.Read.All covers users, groups, applications, service principals, organization and SKU reads.
# Policy.Read.All covers Conditional Access and named locations.
# PIM-for-Groups requires its own AzureADGroup policy and schedule permissions.
$RequiredGraphScopes = @(
    'RoleManagement.Read.Directory'
    'RoleManagementPolicy.Read.AzureADGroup'
    'PrivilegedEligibilitySchedule.Read.AzureADGroup'
    'PrivilegedAssignmentSchedule.Read.AzureADGroup'
    'EntitlementManagement.Read.All'
    'AuditLog.Read.All'
    'Directory.Read.All'
    'Policy.Read.All'
)

# Broader permissions accepted instead of the corresponding required permission.
$BroaderGraphScopes = @{
    'RoleManagement.Read.Directory' = 'RoleManagement.Read.All'
}

$ScriptName, $ScriptVersion = 'Invoke-PrivilegedAccessAudit.ps1', '16.68'
Write-Host "Running $ScriptName version $ScriptVersion" -ForegroundColor Cyan
$UseAppAuth = [bool]($ClientId -or $TenantId -or $CertificateThumbprint)
if ($UseAppAuth) {
    # Thumbprints copied from the certificate dialog carry spaces and an invisible left-to-right mark.
    $CertificateThumbprint = $CertificateThumbprint -replace '[^0-9A-Fa-f]', ''
    if (-not ($CertificateThumbprint -match '^[0-9A-Fa-f]{40}$' -and [guid]::TryParse($ClientId, $([ref][guid]::Empty)) -and [guid]::TryParse($TenantId, $([ref][guid]::Empty)))) {
        throw "App sign-in needs all three: -ClientId and -TenantId (the Application (client) ID and Directory (tenant) ID GUIDs on the app registration's Overview page) and -CertificateThumbprint (40 hex characters)."
    }
    Write-Host "Sign-in: app $ClientId, certificate $CertificateThumbprint" -ForegroundColor Cyan
}
if ($NamingPrefix) { Write-Host "NamingPrefix: '$NamingPrefix'" -ForegroundColor Cyan }
if ($ServiceAccountPrefix) { Write-Host "ServiceAccountPrefix: '$ServiceAccountPrefix'" -ForegroundColor Cyan }
# pwsh -File passes 'a,b' as one string.
$BreakGlassUpn = @($BreakGlassUpn | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
if ($BreakGlassUpn.Count) { Write-Host "BreakGlassUpn: $($BreakGlassUpn -join ', ')" -ForegroundColor Cyan }
Write-Host "Azure sweep: $(if ($AzureSubscriptionId) { "subscription $AzureSubscriptionId only" } else { 'all management groups + all enabled subscriptions' })" -ForegroundColor Cyan
$VersionSlug = ($ScriptVersion -replace '\.', '_')
$RunStartUtc = (Get-Date).ToUniversalTime()
$runClock = [Diagnostics.Stopwatch]::StartNew()
$script:performanceRows = [Collections.Generic.List[object]]::new()
$script:collectionFailures = [Collections.Generic.List[string]]::new()
$script:phase = $null
function Start-AuditPhase {
    param([string]$Name)
    if (-not $PerformanceDiagnostics) { return }
    $now = $runClock.ElapsedMilliseconds
    $p = $script:phase
    if ($p) {
        $times = $p.Times
        $times.Sort()
        $process = [Diagnostics.Process]::GetCurrentProcess()
        $row = [pscustomobject]@{
            Phase = $p.Name
            'Start UTC' = $RunStartUtc.AddMilliseconds($p.Start).ToString('HH:mm:ss')
            'End UTC' = $RunStartUtc.AddMilliseconds($now).ToString('HH:mm:ss')
            Seconds = [math]::Round(($now - $p.Start) / 1000, 2)
            'Graph calls' = $p.Graph
            'ARM calls' = $p.ARM
            'Batch items' = $p.Items
            Pages = $p.Pages
            Objects = $p.Objects
            'Cache hits' = $p.Hits
            'Cache misses' = $p.Misses
            Throttles = $p.Throttles
            Retries = $p.Retries
            'Retry seconds' = $p.Wait
            'Average ms' = $(if ($times.Count) { [math]::Round($p.Total / $times.Count, 1) })
            'P95 ms' = $(if ($times.Count) { $times[[math]::Ceiling($times.Count * 0.95) - 1] })
            'Slowest operation' = $p.Slowest
            'Max ms' = $p.Max
            'Slowest local group' = $p.Group
            'Local group ms' = $p.GroupMs
            'Largest group' = $p.Largest
            'Transitive objects' = $p.Size
            'Working MiB' = [math]::Round($process.WorkingSet64 / 1MB)
            'Peak MiB' = [math]::Round($process.PeakWorkingSet64 / 1MB)
        }
        $script:performanceRows.Add($row)
        Write-Host "  $($p.Name): $($row.Seconds)s; Graph $($p.Graph), ARM $($p.ARM), batch items $($p.Items), retries $($p.Retries), waiting $($p.Wait)s. Slowest: $($p.Slowest) ($($p.Max) ms)." -ForegroundColor DarkGray
    }
    $script:phase = if ($Name) {
        @{
            Name = $Name; Start = $now; Graph = 0; ARM = 0; Items = 0; Pages = 0; Objects = 0
            Hits = 0; Misses = 0; Throttles = 0; Retries = 0; Wait = 0; Total = 0; Slowest = ''; Max = 0
            Times = [Collections.Generic.List[long]]::new(); Group = ''; GroupMs = 0; Largest = ''; Size = 0
        }
    }
}
function Write-CollectionFailure {
    param([string]$Message)
    $script:collectionFailures.Add($Message)
    Write-Warning $Message
}
Start-AuditPhase 'Startup'
# --- Tunable configuration (one value per line) ---
$MaxRetry = 5
$BatchSize = 20
$script:credentialRequests = [Collections.Generic.Queue[long]]::new()
$InactiveDaysThreshold = 90
$InitialRetrySeconds = 5
# Permanent Graph failures - retrying these only wastes MaxRetry rounds of backoff. ResourceTypeNotSupported is what a dynamic-membership group returns from the PIM-for-Groups endpoints; Request_ResourceNotFound is a deleted object.
$NonRetryableErrorPattern = 'ResourceTypeNotSupported|not supported for onboarding|Request_UnsupportedQuery|Authorization_RequestDenied|Request_ResourceNotFound'
# Azure roles treated as privilege-granting when reporting groups that assign Azure privilege (exact name match, case-insensitive).
$AzurePrivilegedRoleArray = @(
    'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator',
    'Access Review Operator Service Role', 'Managed Identity Contributor', 'Key Vault Administrator',
    'Virtual Machine Contributor', 'Storage Account Contributor', 'Security Admin'
)
# Azure Tier 0 = one of these roles at the root (/), a management group or a subscription.
$AzureTier0RoleArray = @('Owner', 'User Access Administrator', 'Role Based Access Control Administrator')
# Built-in role IDs are the same in every tenant; these roles get a row on the 'Azure Role Policies' sheet.
$AzurePolicyRoleIds = [ordered]@{
    '8e3af657-a8ff-443c-a75c-2fe8c4bcb635' = 'Owner'
    '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9' = 'User Access Administrator'
    'f58310d9-a9f6-439a-9e8d-f62e7b41a168' = 'Role Based Access Control Administrator'
    'b24988ac-6180-42a0-ab88-20f7382dd24c' = 'Contributor'
}
$UserAccessAdministratorRoleId = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
# License checks use enabled assignedPlans, so bundled licences are treated the same as standalone licences.
$EntraP2ServicePlanId = 'eec0eb4f-6444-4f95-aba0-50c24d67f998'
$MailboxServicePlanNames = @{
    'efb87545-963c-4e0d-99df-69c6916d9eb0' = 'EXCHANGE_S_ENTERPRISE'
    '8c3069c0-ccdb-44be-ab77-986203a67df2' = 'EXCHANGE_S_ENTERPRISE_GOV'
    '9aaf7827-d63c-4b61-89c3-182f06f82e5c' = 'EXCHANGE_S_STANDARD'
    'e9b4930a-925f-45e2-ac2a-3f7788ca6fdd' = 'EXCHANGE_S_STANDARD_GOV'
    'fc52cc4b-ed7d-472d-bbe7-b081c23ecc56' = 'EXCHANGE_S_STANDARD_MIDMARKET'
    '4a82b400-a79f-41a4-b4e2-e94f5787b113' = 'EXCHANGE_S_DESKLESS'
    '88f4d7ef-a73b-4246-8047-516022144c9f' = 'EXCHANGE_S_DESKLESS_GOV'
    '1126bef5-da20-4f07-b45e-ad25d2581aa8' = 'EXCHANGE_S_ESSENTIALS'
    '90927877-dcff-4af6-b346-2332c0b15bb7' = 'EXCHANGE_B_STANDARD'
}
# methodsRegistered values that are phishing-resistant: the ZTA 21782 list, plus fido2SecurityKey (the older name for FIDO2 keys) and
# passKeyDeviceBoundWindowsHello (a device-bound passkey in Windows Hello).
$PhishingResistantMethods = @('passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator', 'passKeyDeviceBoundWindowsHello', 'windowsHelloForBusiness', 'fido2SecurityKey')
# Graph application permissions with a direct path to Global Administrator (Maester MT.1050), an indirect path (MT.1051), or access to all
# mail or files. Tiering from Maester's Graph permission list; DelegatedPermissionGrant.ReadWrite.All is added to the indirect list.
$GraphTier0Permissions = @(
    'RoleManagement.ReadWrite.Directory', 'RoleAssignmentSchedule.ReadWrite.Directory', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
    'PrivilegedAccess.ReadWrite.AzureADGroup', 'UserAuthenticationMethod.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess',
    'User.DeleteRestore.All', 'User.EnableDisableAccount.All'
)
$GraphIndirectPermissions = @(
    'AdministrativeUnit.ReadWrite.All', 'Application.ReadWrite.All', 'Application.ReadWrite.OwnedBy', 'AppRoleAssignment.ReadWrite.All',
    'DelegatedPermissionGrant.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementRBAC.ReadWrite.All',
    'Directory.ReadWrite.All', 'Domain.ReadWrite.All', 'EntitlementManagement.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All',
    'Organization.ReadWrite.All', 'Policy.ReadWrite.AuthenticationMethod', 'Policy.ReadWrite.PermissionGrant',
    'PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup', 'RoleEligibilitySchedule.ReadWrite.Directory',
    'RoleManagementPolicy.ReadWrite.AzureADGroup', 'RoleManagementPolicy.ReadWrite.Directory', 'User.ReadWrite.All',
    'User-PasswordProfile.ReadWrite.All'
)
$GraphDataAccessPermissions = @('Mail.ReadWrite', 'Files.ReadWrite.All', 'Sites.FullControl.All')
$GraphAppId = '00000003-0000-0000-c000-000000000000'
# appOwnerOrganizationId of Microsoft first-party apps.
$MicrosoftTenantIds = @('f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47')
# SP-CREDENTIAL-LONG-LIVED: a privileged service principal's credential is valid for longer than this.
$CredentialMaxDays = 180
# Framework test IDs for the Findings 'References' column (see FRAMEWORK-MAPPING.md).
$FindingReferences = @{
    'ENTRA-GROUP-ACTIVE-NO-PIMGROUPS' = 'CIS 5.3.1; ZTA 21815, 21816; MT.1031; CISA MS.AAD.7.4'
    'ENTRA-USER-DIRECT-ACTIVE'        = 'CIS 5.3.1; ZTA 21815, 21816; MT.1031; CISA MS.AAD.7.4, 7.5'
    'PIMGROUP-PERMANENT-MEMBERS'      = 'CIS 5.3.1; ZTA 21815'
    'GROUP-CA-NOT-PROTECTED'          = 'ZTA 21832; MT.1035'
    'TIER0-PIM-PERMANENT-ACTIVE'      = 'CIS 5.3.1; ZTA 21815; CISA MS.AAD.7.4'
    'TIER0-PIM-APPROVAL'              = 'CIS 5.3.4, 5.3.5; ZTA 21817; CISA MS.AAD.7.6'
    'TIER0-PIM-NOTIFICATIONS'         = 'ZTA 21819, 21820, 21899; CISA MS.AAD.7.7, 7.8, 7.9'
    'ENTRA-GA-COUNT'                  = 'CIS 1.1.3; ZTA 21812; MT.1032; CISA MS.AAD.7.1'
    'ROLE-TIER-UNCLASSIFIED'          = 'CIS 5.3.1; ZTA 21815, 21816'
    'ADMIN-SYNCED'                    = 'CIS 1.1.1; ZTA 21814; MT.1026, MT.1081; CISA MS.AAD.7.3'
    'ADMIN-LICENSED'                  = 'CIS 1.1.4; MT.1028'
    'ADMIN-NO-ENTRA-P2'               = 'CIS 5.2.2.6, 5.2.2.7; ZTA 21797, 21799; MT.1012, MT.1013'
    'ADMIN-INACTIVE'                  = 'ZTA 21854; MT.1029'
    'ADMIN-DISABLED'                  = 'ZTA 21854; MT.1029'
    'ADMIN-GUEST'                     = 'ZTA 22128; MT.1025'
    'ADMIN-NO-MFA'                    = 'CIS 5.2.3.4'
    'ADMIN-NO-PHISHING-RESISTANT'     = 'ZTA 21782; CIS 5.2.2.5'
    'ADMIN-BREAKGLASS-MISSING'        = 'CIS 1.1.2; ZTA 21835'
    'ADMIN-BREAKGLASS-CONFIG'         = 'CIS 1.1.2; ZTA 21835'
    'ADMIN-BREAKGLASS-COUNT'          = 'CIS 1.1.2; ZTA 21835'
    'ADMIN-BREAKGLASS-NOT-EXCLUDED'   = 'CIS 1.1.2; MT.1005, MT.1034, MT.1191'
    'GROUP-NESTED'                    = 'ZTA 21882'
    'AZ-ROOT-ELEVATED'                = 'ZTA 21788; MT.1056'
    'AZ-TIER0-STANDING'               = 'ZTA 21788'
    'SP-ENTRA-ROLE'                   = 'CIS 5.3.1; ZTA 21836; MT.1027, MT.1207, MT.1209'
    'SP-AZURE-TIER0'                  = 'ZTA 21836'
    'SP-PRIVILEGED-INACTIVE'          = 'ZTA 21770, 21771; MT.1079'
    'SP-GRAPH-TIER0'                  = 'MT.1050, MT.1223'
    'SP-GRAPH-HIGH-RISK'              = 'MT.1051, MT.1223'
    'SP-PRIVILEGED-SECRET'            = 'CIS 5.1.5.3; ZTA 21772; MT.1027'
    'SP-CREDENTIAL-LONG-LIVED'        = 'CIS 5.1.5.4, 5.1.5.6; ZTA 21773, 21992; MT.1198'
    'SP-FIRSTPARTY-CREDENTIAL'        = 'ZTA 21774, 21896'
    'SP-PRIVILEGED-OWNER'             = 'ZTA 21868; MT.1077, MT.1078'
    'SP-CREDENTIAL-EXPIRED'           = 'MT.1199'
}
Write-Host "InactiveDaysThreshold: $InactiveDaysThreshold days (accounts idle longer are flagged inactive)" -ForegroundColor Cyan
$Tier0RoleArray = @(
    'Application Administrator', 'Cloud Application Administrator', 'Conditional Access Administrator', 'Global Administrator',
    'Hybrid Identity Administrator', 'Partner Tier2 Support', 'Privileged Authentication Administrator', 'Privileged Role Administrator',
    'Domain Name Administrator', 'Intune Administrator', 'Security Administrator'
)
$Tier1RoleArray = @(
    'AI Administrator', 'Agent Registry Administrator', 'Global Reader', 'License Administrator', 'Azure DevOps Administrator',
    'Azure Information Protection Administrator', 'Power Platform Administrator', 'Compliance Administrator',
    'Attribute Provisioning Administrator', 'Authentication Administrator', 'Authentication Extensibility Administrator',
    'Authentication Policy Administrator', 'B2C IEF Keyset Administrator', 'Cloud App Security Administrator',
    'Directory Synchronization Accounts', 'Directory Writers', 'Dynamics 365 Administrator', 'Exchange Administrator',
    'External ID User Flow Administrator', 'External Identity Provider Administrator', 'Global Secure Access Administrator',
    'Groups Administrator', 'Helpdesk Administrator', 'Identity Governance Administrator', 'Knowledge Administrator',
    'Lifecycle Workflows Administrator', 'Microsoft 365 Backup Administrator', 'Microsoft 365 Migration Administrator',
    'On Premises Directory Sync Account', 'Partner Tier1 Support', 'Password Administrator', 'Security Operator',
    'SharePoint Administrator', 'Skype for Business Administrator', 'Teams Administrator', 'Teams Telephony Administrator',
    'User Administrator', 'Windows 365 Administrator', 'Yammer Administrator', 'Agent ID Administrator'
)
$Tier2RoleArray = @(
    'Application Developer', 'B2C IEF Policy Administrator', 'Billing Administrator', 'Cloud Device Administrator',
    'Customer Lockbox Access Approver', 'Exchange Recipient Administrator', 'External ID User Flow Attribute Administrator',
    'Microsoft Entra Joined Device Local Administrator', 'Azure AD Joined Device Local Administrator', 'Security Reader',
    'Teams Communications Administrator', 'Teams Communications Support Engineer'
)
# --- Strict-mode + module guard ---
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$GraphModules = @(
    'Microsoft.Graph.Authentication', 'Microsoft.Graph.Identity.Governance', 'Microsoft.Graph.Identity.SignIns',
    'Microsoft.Graph.Groups', 'Microsoft.Graph.Users', 'Microsoft.Graph.Identity.DirectoryManagement'
)
if ($ExportConditionalAccess) {
    $GraphModules += 'Microsoft.Graph.Applications', 'Microsoft.Graph.DirectoryObjects', 'Microsoft.Graph.Beta.Identity.SignIns'
}
$AzureModules = @('Az.Accounts', 'Az.Resources')
$GraphModuleVersion = '2.41.2'
$RequiredModules = @('ImportExcel') + $AzureModules
# Every Microsoft.Graph.* submodule must resolve to ONE version. Graph 2.41.0+ isolates its sign-in dependencies from ImportExcel/Az.
# Cmdlet gotchas: Get-Module has no -RequiredVersion, and Install-Module/Import-Module accept -RequiredVersion only with a SINGLE name.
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
        }) + @(if (-not $LoadedGraphAsm) {
            [System.Runtime.Loader.AssemblyLoadContext]::Default.Assemblies | Where-Object {
                $_.GetName().Name -like 'Microsoft.Identity.Client*' -and -not (& $IsGraphOwned $_.Location)
            } | ForEach-Object {
                "$($_.GetName().Name) v$($_.GetName().Version) ($($_.Location))"
            }
        }))
if ($ForeignIdentityLibs.Count) {
    throw "Another module has already loaded conflicting Microsoft sign-in libraries into this PowerShell session:`n  - $($ForeignIdentityLibs -join "`n  - ")`nConnect-MgGraph may fail, and .NET cannot unload them. Open a new PowerShell 7.6 session, or run: pwsh -NoProfile -File '.\Invoke-PrivilegedAccessAudit.ps1' ..."
}
$MissingModules = @($RequiredModules | Where-Object { -not (Get-Module -ListAvailable -Name $_) })
$MissingGraphModules = @($GraphModules | Where-Object {
        $m = $_
        -not (@(Get-Module -ListAvailable -Name $m) | Where-Object { $_.Version -eq [version]$GraphModuleVersion })
    })
if ($MissingGraphModules.Count) {
    Write-Host "Aligning Graph modules to v${GraphModuleVersion}: $($MissingGraphModules -join ', ')" -ForegroundColor Yellow
    foreach ($m in $MissingGraphModules) {
        Install-Module -Name $m -RequiredVersion $GraphModuleVersion -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
    }
}
$StaleGraphVersions = @(Get-Module -ListAvailable -Name 'Microsoft.Graph.*' | Where-Object {
        $GraphModules -contains $_.Name -and $_.Version -ne [version]$GraphModuleVersion
    } | Select-Object -ExpandProperty Version | Sort-Object -Unique)
if ($StaleGraphVersions.Count) {
    Write-Host "Other Microsoft.Graph versions are installed ($($StaleGraphVersions -join ', ')); this session pins v$GraphModuleVersion. To remove them: Get-Module -ListAvailable Microsoft.Graph*|Where-Object Version -ne '$GraphModuleVersion'|ForEach-Object { Uninstall-Module -Name `$_.Name -RequiredVersion `$_.Version -Force }" -ForegroundColor DarkYellow
}
foreach ($m in $GraphModules) {
    Import-Module -Name $m -RequiredVersion $GraphModuleVersion -ErrorAction Stop
}  # Authentication is element 0 and must load before the other Graph submodules.
if ($MissingModules.Count) {
    Write-Host "Installing missing module(s): $($MissingModules -join ', ')" -ForegroundColor Yellow
    Install-Module -Name $MissingModules -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
}
Import-Module -Name 'ImportExcel' -ErrorAction Stop  # after Graph, never before
$RequiredCommands = @{
    'Microsoft.Graph.Authentication'               = @('Connect-MgGraph', 'Get-MgContext', 'Invoke-MgGraphRequest')
    'Microsoft.Graph.Identity.Governance'          = @(
        'Get-MgEntitlementManagementAssignment',
        'Get-MgRoleManagementDirectoryRoleAssignmentSchedule', 'Get-MgRoleManagementDirectoryRoleDefinition',
        'Get-MgRoleManagementDirectoryRoleEligibilitySchedule'
    )
    'Microsoft.Graph.Identity.SignIns'             = @('Get-MgPolicyRoleManagementPolicyAssignment')
    'Microsoft.Graph.Groups'                       = @('Get-MgGroup')
    'Microsoft.Graph.Users'                        = @('Get-MgUser')
    'Microsoft.Graph.Identity.DirectoryManagement' = @('Get-MgOrganization', 'Get-MgSubscribedSku')
    'ImportExcel'                                  = @('Export-Excel', 'Set-ExcelRange')
}
if ($ExportConditionalAccess) {
    $RequiredCommands['Microsoft.Graph.Applications'] = @('Get-MgServicePrincipal')
    $RequiredCommands['Microsoft.Graph.DirectoryObjects'] = @('Get-MgDirectoryObject')
    $RequiredCommands['Microsoft.Graph.Beta.Identity.SignIns'] = @(
        'Get-MgBetaIdentityConditionalAccessPolicy', 'Get-MgBetaIdentityConditionalAccessNamedLocation',
        'Get-MgBetaPolicyAuthenticationStrengthPolicy'
    )
}
$MissingCommands = @($RequiredCommands.GetEnumerator() | ForEach-Object {
        $module = $_.Key
        $_.Value | Where-Object {
            -not (Get-Command -Name $_ -Module $module -ErrorAction SilentlyContinue)
        } | ForEach-Object { "$_ [$module]" }
    })
if ($MissingCommands.Count) {
    throw "Required command(s) unavailable after module import:`n  - $($MissingCommands -join "`n  - ")`nUpdate the listed module(s), for example: Update-Module -Name Microsoft.Graph -Force"
}
# --- Reflection helpers: dictionary/PSObject property access, nested + dotted-path lookup, null/blank coalesce ---
function Get-PropertyValue {
    param(
        $Object,
        [string]$PropertyName
    )
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($null -ne $Object[$PropertyName]) { return $Object[$PropertyName] }
        foreach ($k in $Object.Keys) {
            if ([string]$k -ieq $PropertyName) { return $Object[$k] }
        }
        return $null
    }
    $Object.PSObject.Properties[$PropertyName]?.Value
}
function Test-PropertyPresent {
    param(
        $Object,
        [string]$PropertyName
    )
    if ($null -eq $Object) { return $false }
    if ($Object -is [System.Collections.IDictionary]) {
        foreach ($key in $Object.Keys) {
            if ([string]$key -ieq $PropertyName) { return $true }
        }
        return $false
    }
    $null -ne $Object.PSObject.Properties[$PropertyName]
}
function Get-NestedProp {
    param(
        $Object,
        [string]$Outer,
        [string]$Inner
    )
    Get-PropertyValue (Get-PropertyValue $Object $Outer) $Inner
}
function Get-Path {
    param(
        $Object,
        [string]$Path
    )
    $cur = $Object
    foreach ($seg in ($Path -split '\.')) {
        if ($null -eq $cur) { return $null }
        $cur = Get-PropertyValue $cur $seg
    }
    $cur
}
function Coalesce {
    param([Parameter(ValueFromRemainingArguments)]$Values)
    foreach ($v in $Values) {
        if (-not [string]::IsNullOrWhiteSpace([string]$v)) { return [string]$v }
    }
    $null
}
# --- Graph connection + scope validation (prompts Connect-MgGraph if context is missing or insufficient) ---
function Assert-GraphReady {
    param([Parameter(Mandatory)][string[]]$RequiredScopes)
    $getContext = {
        try { Get-MgContext -ErrorAction Stop } catch { $null }
    }
    $ctx = & $getContext
    # App sign-in always connects, so an existing user context is never reused.
    $currentScopes = @(if (-not $UseAppAuth -and $ctx -and -not [string]::IsNullOrWhiteSpace([string]$ctx.Account)) {
            $ctx.Scopes | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
        })
    $missingScopes = @($RequiredScopes | Where-Object {
            $currentScopes -notcontains $_ -and $currentScopes -notcontains $BroaderGraphScopes[$_]
        })
    if ($currentScopes.Count -eq 0 -or $missingScopes.Count) {
        Write-Host 'Connecting to Graph...' -ForegroundColor Yellow
        if ($UseAppAuth) {
            Connect-MgGraph -ClientId $ClientId -TenantId $TenantId -CertificateThumbprint $CertificateThumbprint -ContextScope Process -ErrorAction Stop
        } else {
            $connectParameters = @{
                Scopes       = $RequiredScopes
                ContextScope = 'Process'
                ErrorAction  = 'Stop'
            }
            if ($ctx -and -not [string]::IsNullOrWhiteSpace([string]$ctx.TenantId)) {
                $connectParameters.TenantId = $ctx.TenantId
            }
            Connect-MgGraph @connectParameters
        }
        $ctx = & $getContext
        $currentScopes = @(if ($ctx) {
                $ctx.Scopes | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
            })
    }
    $missingScopes = @($RequiredScopes | Where-Object {
            $currentScopes -notcontains $_ -and $currentScopes -notcontains $BroaderGraphScopes[$_]
        })
    if ($missingScopes.Count) {
        if ($UseAppAuth) {
            throw "App $ClientId is missing Microsoft Graph application permission(s): $(($missingScopes | Sort-Object) -join ', '). Add them to the app registration (API permissions > Microsoft Graph > Application permissions) and grant admin consent."
        }
        throw "Missing Graph scope(s): $(($missingScopes | Sort-Object) -join ', '). Reconnect with: Connect-MgGraph -Scopes $(($RequiredScopes | Sort-Object) -join ',') -ContextScope Process"
    }
    try {
        $script:organization = if ($ExportConditionalAccess) {
            Get-MgOrganization -Top 1 -ErrorAction Stop
        } else {
            Get-MgOrganization -Top 1 -Property 'displayName' -ErrorAction Stop
        }
        $tenantName = [string](Get-PropertyValue $script:organization 'DisplayName')
        if (-not $tenantName) { $tenantName = [string]$ctx.TenantId }
        $script:ReportTenantName = $tenantName
        Write-Host "Connected as: $(if ($UseAppAuth) { "app $($ctx.AppName) ($ClientId)" } else { $ctx.Account }) | Tenant: $tenantName" -ForegroundColor Green
        $null = Get-MgUser -Top 1 -Property 'Id', 'UserPrincipalName', 'SignInActivity' -ErrorAction Stop
    } catch {
        $msg = [string]$_.Exception.Message
        if ($msg -match 'Authentication_RequestFromUnsupportedUserRole|User is not in the allowed roles') {
            throw "The signed-in account has the required Graph scopes but does not have an Entra role that is allowed the activity. Pim with the required role. If it still doesn't work, remove cached tokens from your profile:`nRemove-Item `"$env:LOCALAPPDATA\.IdentityService\mg.msal.cache.*`" -Force"
        }
        if ($msg -match 'InvalidAuthenticationToken|Access token has expired|Lifetime validation failed|token is expired') {
            throw "The Graph access token appears stale or invalid. Remove cached tokens, reconnect, and retry:`nRemove-Item `"$env:LOCALAPPDATA\.IdentityService\mg.msal.cache.*`" -Force"
        }
        throw
    }
}
# --- Connect now; everything below assumes Graph is live ---
Assert-GraphReady -RequiredScopes $RequiredGraphScopes
$ReportTenantId = [string](Get-MgContext).TenantId
$ReportAccount = if ($UseAppAuth) {
    "app $((Get-MgContext).AppName) ($ClientId), certificate $CertificateThumbprint"
} else { [string](Get-MgContext).Account }
if (-not $OutputPath) {
    $OutputPath = ".\PrivilegedAccessAudit_$($ReportTenantName -replace '[^A-Za-z0-9.-]', '_')_$($RunStartUtc.ToString('yyyyMMdd-HHmm'))_v$VersionSlug.xlsx"
    $outputStem = [System.IO.Path]::GetFileNameWithoutExtension($OutputPath)
    $outputDirectory = [System.IO.Path]::GetDirectoryName($OutputPath)
    for ($suffix = 2; Test-Path -LiteralPath $OutputPath; $suffix++) {
        $OutputPath = [System.IO.Path]::Combine($outputDirectory, "${outputStem}-$suffix.xlsx")
    }
}
Write-Host "Output: $OutputPath" -ForegroundColor Cyan
Import-Module -Name $AzureModules -ErrorAction Stop  # Az last: Graph assemblies are already bound by this point
$MissingAzureCommands = @('Connect-AzAccount', 'Get-AzAccessToken', 'Get-AzContext', 'Set-AzContext', 'Get-AzRoleDefinition', 'Get-AzManagementGroup', 'Get-AzSubscription' | Where-Object {
        -not (Get-Command -Name $_ -ErrorAction SilentlyContinue)
    })
if ($MissingAzureCommands.Count) {
    throw "Azure command(s) unavailable after import: $($MissingAzureCommands -join ', '). Update Az.Accounts and Az.Resources."
}
Write-Host '--- Starting PIM Audit ---' -ForegroundColor Cyan
# --- Retry/backoff + Graph paging + batch request helpers ---
# Permanent failures (see $NonRetryableErrorPattern) rethrow on the FIRST attempt: a dynamic group hitting the PIM endpoints returns ResourceTypeNotSupported forever, and five rounds of backoff per group is pure wasted wall-clock.
function Get-RetryDelay {
    param($Headers, [int]$Attempt, [string]$Message, [int]$InitialDelay = $InitialRetrySeconds)
    $header = if ($Headers -is [System.Net.Http.Headers.HttpResponseHeaders]) {
        [string]$Headers.RetryAfter
    } elseif ($Headers) { [string](Get-PropertyValue $Headers 'Retry-After') }
    if ($header -match '^\d+$') { return [int]$header }
    $until = [datetimeoffset]::MinValue
    if ($header -and [datetimeoffset]::TryParse($header, [ref]$until)) {
        return [math]::Max(0, [math]::Ceiling(($until - [datetimeoffset]::UtcNow).TotalSeconds))
    }
    if ($Message -match 'retry\s*after[^0-9]*(\d+)') { return [int]$matches[1] }
    [math]::Min(120, $InitialDelay * [math]::Pow(2, $Attempt - 1) + (Get-Random -Maximum 3))
}
function Wait-AuditRetry {
    param([string]$Description, [int]$Seconds, [int]$Count = 1)
    if ($script:phase) {
        $script:phase.Retries += $Count
        $script:phase.Wait += $Seconds
    }
    Write-Warning "$Description. Retrying in ${Seconds}s."
    Start-Sleep -Seconds $Seconds
}
function Wait-CredentialBudget {
    param([int]$Count)
    # Credential selections are limited to 150 requests per tenant per minute, including batch items.
    $queue = $script:credentialRequests
    while ($queue.Count + $Count -gt 150) {
        $remaining = 60000 - ($runClock.ElapsedMilliseconds - $queue.Peek())
        if ($remaining -gt 0) {
            Write-Verbose "Pacing credential inventory for $remaining ms."
            Start-Sleep -Milliseconds $remaining
        }
        $null = $queue.Dequeue()
    }
    for ($i = 0; $i -lt $Count; $i++) { $queue.Enqueue($runClock.ElapsedMilliseconds) }
}
function Invoke-WithRetry {
    param(
        [Parameter(Mandatory)][scriptblock]$Operation,
        [Parameter(Mandatory)][string]$Description,
        [int]$MaxAttempts = $MaxRetry,
        [int]$InitialDelaySeconds = $InitialRetrySeconds,
        [ValidateSet('Graph', 'ARM')][string]$Service = 'Graph'
    )
    $attempt = 0
    while ($attempt -lt $MaxAttempts) {
        $attempt++
        if ($script:phase) {
            $script:phase[$Service]++
            $startMs = $runClock.ElapsedMilliseconds
        }
        try {
            # Buffer a single attempt so a failed SDK enumeration cannot emit a partial result twice.
            $result = & $Operation
            return $result
        } catch {
            $msg = [string]$_.Exception.Message
            $response = Get-PropertyValue $_.Exception 'Response'
            $code = [int](Get-PropertyValue $response 'StatusCode')
            if (-not $code -and $msg -match '\b([45]\d\d)\b') { $code = [int]$matches[1] }
            if ($msg -match 'TooManyRequests|too many requests|throttl') { $code = 429 }
            if ($code -eq 429 -and $script:phase) { $script:phase.Throttles++ }
            if (-not $code -and $_.Exception -is [Management.Automation.RuntimeException]) { throw }
            if ($msg -match $script:NonRetryableErrorPattern) { throw }
            if ($code -and $code -notin 408, 429, 500, 502, 503, 504) { throw }
            if ($attempt -ge $MaxAttempts) { throw }
            $wait = Get-RetryDelay (Get-PropertyValue $response 'Headers') $attempt $msg $InitialDelaySeconds
        } finally {
            if ($script:phase) {
                $elapsed = $runClock.ElapsedMilliseconds - $startMs
                $script:phase.Times.Add($elapsed)
                $script:phase.Total += $elapsed
                if ($elapsed -gt $script:phase.Max) {
                    $script:phase.Max = $elapsed
                    $script:phase.Slowest = $Description
                }
            }
        }
        Wait-AuditRetry "$Description failed $attempt/$MaxAttempts (status $code)" $wait
    }
}
function Get-GraphCollection {
    param(
        [string]$Uri,
        [string]$Activity = 'Graph query',
        [switch]$Quiet,
        [hashtable]$Headers = @{},
        [switch]$Stream
    )
    $all = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    $page = 0
    $rows = 0
    while ($next) {
        $page++
        $resp = Invoke-WithRetry -Description "$Activity page $page" -Operation {
            if ($Uri -match 'keyCredentials') { Wait-CredentialBudget 1 }
            Invoke-MgGraphRequest -Method GET -Uri $next -Headers $Headers -ErrorAction Stop
        }
        if ($null -eq $resp -or $null -eq $resp['value']) { throw "$Activity page $page has no collection." }
        $rows += $resp['value'].Count
        if ($Stream) { $resp['value'] } else { foreach ($item in $resp['value']) { $all.Add($item) } }
        if ($script:phase) { $script:phase.Pages++; $script:phase.Objects += $resp['value'].Count }
        $next = Get-PropertyValue $resp '@odata.nextLink'
        if (-not $Quiet -and ($page -eq 1 -or $page % 10 -eq 0 -or -not $next)) {
            Write-Host "  $Activity page $page, rows: $rows" -ForegroundColor DarkGray
        }
    }
    $all
}
# --- ARM token + ARM paging --- Az.Accounts 5.x returns .Token as a SecureString; passing that straight into a Bearer header yields "System.Security.SecureString" and a 401. Convert once per call and keep ARM paging strict-mode safe (Invoke-RestMethod objects have no 'nextLink' property on the final page).
function Get-ArmToken {
    $t = (Get-AzAccessToken -ResourceUrl 'https://management.azure.com/' -ErrorAction Stop).Token
    if ($t -is [securestring]) { [System.Net.NetworkCredential]::new('', $t).Password } else { [string]$t }
}
function Get-AzRestCollection {
    param(
        [Parameter(Mandatory)][string]$Uri,
        [string]$Activity = 'Azure query',
        [switch]$Quiet,
        [switch]$ThrowOnFailure
    )
    $all = [System.Collections.Generic.List[object]]::new()
    $token = Get-ArmToken
    $next = $Uri
    while ($next) {
        try {
            $resp = Invoke-WithRetry -Service ARM -Description $Activity -Operation {
                Invoke-RestMethod -Method GET -Uri $next -Headers @{ Authorization = "Bearer $token" } -ErrorAction Stop
            }
        } catch {
            if ($ThrowOnFailure) { throw }
            Write-CollectionFailure "$Activity failed: $($_.Exception.Message)"
            break
        }
        if ($script:phase) { $script:phase.Pages++; $script:phase.Objects += @($resp.value).Count }
        foreach ($item in @(Get-PropertyValue $resp 'value')) { $null = $all.Add($item) }
        $next = [string](Get-PropertyValue $resp 'nextLink')
    }
    if (-not $Quiet) { Write-Host "  $Activity rows: $($all.Count)" -ForegroundColor DarkGray }
    $all
}
function Get-GraphBatchResponseMap {
    param(
        [object[]]$RequestItems,
        [string]$ApiVersion,
        [string]$Activity,
        [switch]$AllowNotFound
    )
    $map = @{}
    if (-not $RequestItems) { return $map }
    $chunks = [int][Math]::Ceiling($RequestItems.Count / $BatchSize)
    for ($c = 0; $c -lt $chunks; $c++) {
        $s = $c * $BatchSize
        $e = [Math]::Min($s + $BatchSize - 1, $RequestItems.Count - 1)
        $pending = @{}
        foreach ($item in $RequestItems[$s..$e]) {
            $id = [string]$item.Key
            $request = @{ id = $id; method = 'GET'; url = [string]$item.Url }
            if ($item.Url -match '/microsoft\.graph\.group\?') { $request.headers = @{ ConsistencyLevel = 'eventual' } }
            $pending[$id] = $request
        }
        for ($round = 1; $pending.Count; $round++) {
            $body = @{ requests = @($pending.Values) } | ConvertTo-Json -Depth 6 -Compress
            try {
                $resp = Invoke-WithRetry -Description "$Activity batch $($c+1)" -Operation {
                    $credentialCount = @($pending.Values | Where-Object { $_.url -match 'keyCredentials' }).Count
                    if ($credentialCount) { Wait-CredentialBudget $credentialCount }
                    if ($script:phase) { $script:phase.Items += $pending.Count }
                    Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/$ApiVersion/`$batch" -Body $body -ContentType 'application/json' -ErrorAction Stop
                }
            } catch {
                Write-CollectionFailure "$Activity batch $($c+1) incomplete ($($pending.Count) requests): $($_.Exception.Message)"
                break
            }
            $wait = 0
            $seen = @{}
            foreach ($r in $resp.responses) {
                $id = [string]$r.id
                if (-not $pending.ContainsKey($id)) { throw "Unexpected $Activity response ID: $id" }
                $seen[$id] = $true
                $status = [int]$r.status
                if ($status -eq 429 -and $script:phase) { $script:phase.Throttles++ }
                if ($status -in 408, 429, 500, 502, 503, 504 -and $round -lt $MaxRetry) {
                    $delay = Get-RetryDelay (Get-PropertyValue $r 'headers') $round
                    $wait = [math]::Max([int]$wait, [int]$delay)
                    continue
                }
                $pending.Remove($id)
                if ($status -ge 200 -and $status -lt 300) {
                    $nextPage = [string](Get-PropertyValue $r.body '@odata.nextLink')
                    if ($script:phase) {
                        $script:phase.Pages++
                        $script:phase.Objects += $(if ($null -ne $r.body['value']) { $r.body['value'].Count } else { 1 })
                    }
                    if ($nextPage) {
                        try {
                            $more = @(Get-GraphCollection -Uri $nextPage -Activity "$Activity continuation $id" -Quiet -Headers @{ ConsistencyLevel = 'eventual' })
                            $r.body['value'] = @($r.body['value']) + $more
                            $r.body.Remove('@odata.nextLink')
                        } catch {
                            Write-CollectionFailure "$Activity continuation failed for $id`: $($_.Exception.Message)"
                            continue
                        }
                    }
                } elseif (-not ($AllowNotFound -and $status -eq 404)) {
                    $reason = Get-NestedProp (Get-PropertyValue $r 'body') 'error' 'code'
                    Write-CollectionFailure "$Activity failed for $id (HTTP $status $reason)."
                }
                $map[$id] = $r
            }
            foreach ($id in @($pending.Keys)) {
                if (-not $seen.ContainsKey($id)) {
                    $pending.Remove($id)
                    Write-CollectionFailure "$Activity missing response for $id."
                }
            }
            if ($pending.Count) { Wait-AuditRetry "$Activity`: $($pending.Count) transient batch errors" $wait $pending.Count }
        }
        if ($chunks -gt 1 -and ($c % 10 -eq 0 -or $c -eq $chunks - 1)) {
            Write-Host "  $Activity batch $($c+1) of $chunks completed." -ForegroundColor DarkGray
        }
    }
    $map
}
# --- Principal/role unpackers (handle Graph SDK + AdditionalProperties fallbacks) ---
function Get-PrincipalProp {
    param(
        $Object,
        [string]$Prop,
        [string]$AltProp,
        [switch]$FallbackToId
    )
    if ($null -eq $Object) { return $null }
    $v = Coalesce (Get-NestedProp $Object 'AdditionalProperties' $Prop) (Get-PropertyValue $Object $AltProp)
    if ($v) { return $v }
    if ($FallbackToId) { return Coalesce (Get-PropertyValue $Object 'Id') }
    $null
}
function Get-DisplayName {
    param($O)
    Get-PrincipalProp $O 'displayName'       'DisplayName'       -FallbackToId
}
function Get-UPNFromPrincipal {
    param($O)
    Get-PrincipalProp $O 'userPrincipalName' 'UserPrincipalName'
}
function Get-PrincipalId {
    param($A)
    if ($null -eq $A) { return $null }
    Coalesce (Get-PropertyValue $A 'PrincipalId') (Get-NestedProp $A 'Principal' 'Id')
}
function Get-PrincipalType {
    param($A)
    if ($null -eq $A) { return $null }
    $pt = Get-PropertyValue $A 'PrincipalType'
    if ($pt) { return ([string]$pt).ToLowerInvariant() }
    $principal = Get-PropertyValue $A 'Principal'
    $od = Get-PropertyValue $principal '@odata.type'
    if (-not $od) { $od = Get-NestedProp $principal 'AdditionalProperties' '@odata.type' }
    if ($od) { return (([string]$od) -replace '^#microsoft\.graph\.', '').ToLowerInvariant() }
    $null
}
function Get-RoleId {
    param($O)
    if ($null -eq $O) { return $null }
    Coalesce (Get-PropertyValue $O 'RoleDefinitionId') (Get-NestedProp $O 'RoleDefinition' 'Id')
}
function Get-RoleNameFromAssignment {
    param($A)
    $rid = Get-RoleId $A
    if ($rid -and $script:roleNameById.ContainsKey($rid)) { return $script:roleNameById[$rid] }
    Coalesce (Get-NestedProp $A 'RoleDefinition' 'DisplayName') $rid
}
# --- Sheet-1 cell joiners for Active/Eligible columns (both append [PIM-enabled-group: status] for groups) ---
function Join-Names {
    param(
        [object[]]$Items,
        [ValidateSet('Active', 'Eligible')][string]$Mode,
        [hashtable]$DirectEligibleUpnMap = @{}
    )
    if (-not $Items -or $Items.Length -eq 0) { return '' }
    $entries = [System.Collections.Generic.List[string]]::new()
    foreach ($it in $Items) {
        $pType = Get-PrincipalType $it
        $p = Get-PropertyValue $it 'Principal'
        if ($pType -eq 'group') {
            $gid = Get-PrincipalId $it
            $gname = if ($p) { Get-DisplayName $p } else { $gid }
            if (-not $gname) { continue }
            $status = if ($gid -and $null -ne $script:pimGroupEnabledCache[$gid]) {
                if ($script:pimGroupEnabledCache[$gid]) { 'Yes' } else { 'No' }
            } else { 'Unknown' }
            $window = if ($Mode -eq 'Active') { "; $(Get-EntraAssignmentWindow $it)" } else { '' }
            $null = $entries.Add("$gname [PIM-enabled-group: $status$window]")
        } elseif ($pType -eq 'user') {
            if ($Mode -eq 'Active') {
                $aType = Get-PropertyValue $it 'AssignmentType'
                if (-not $aType -or ([string]$aType).Trim() -ine 'Assigned') { continue }
                $upn = if ($p) { Get-UPNFromPrincipal $p } else { $null }
                if ($upn) { $null = $entries.Add("$upn [direct, $(Get-EntraAssignmentWindow $it)]") }
            } else {
                $uid = Get-PrincipalId $it
                if (-not $uid -or -not $DirectEligibleUpnMap.ContainsKey($uid)) { continue }
                $upn = $DirectEligibleUpnMap[$uid]
                if ($upn) { $null = $entries.Add("$upn [direct assigned]") }
            }
        }
    }
    ($entries | Sort-Object -Unique) -join "`n"
}
# --- Risk-tier classification (Tier0..Tier3) + recent-sign-in window check ---
function Get-Risk {
    param([string]$N)
    if ($Tier0RoleArray -contains $N) { 'Tier0' } elseif ($Tier1RoleArray -contains $N) { 'Tier1' } elseif ($Tier2RoleArray -contains $N) { 'Tier2' } else { 'Tier3' }
}
function Get-HighestTier {
    param([string[]]$RoleNames)
    if (-not $RoleNames -or $RoleNames.Length -eq 0) { return 'Tier3' }
    $best = 3
    foreach ($n in $RoleNames) {
        $x = [int]((Get-Risk $n) -replace 'Tier', '')
        if ($x -lt $best) { $best = $x }
        if (!$best) { break }
    }
    "Tier$best"
}
function Test-ShouldIncludeBp2Finding {
    param(
        [Parameter(Mandatory)][string]$RoleName,
        [string]$UserPrincipalName,
        [string]$UserId
    )
    if ((Get-Risk $RoleName) -eq 'Tier3') { return $false }
    # CIS 5.3.1 allows up to two break-glass accounts to hold Global Administrator permanently.
    if ($RoleName -eq 'Global Administrator' -and $UserId -and $script:breakGlassIds.Contains($UserId)) { return $false }
    if ($script:ServiceAccountPrefix -and $UserPrincipalName -and $UserPrincipalName.StartsWith($script:ServiceAccountPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { return $false }
    $true
}
function Test-RecentSignIn {
    param(
        [string]$LastSignIn,
        [int]$ThresholdDays = $script:InactiveDaysThreshold,
        $AccountEnabled,
        [switch]$RequireEnabled
    )
    if ($RequireEnabled -and $AccountEnabled -ne $true) { return $false }
    if (-not $LastSignIn) { return $false }
    try { ([datetime]$LastSignIn) -gt (Get-Date).AddDays(-$ThresholdDays) } catch { $false }
}
# --- Group/user tracking + access-package membership label builder ---
function Add-RoleAssignmentGroup {
    param(
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$GroupName,
        [Parameter(Mandatory)][string]$RoleName
    )
    if (-not $script:roleAssignmentGroupMap.ContainsKey($GroupId)) {
        $script:roleAssignmentGroupMap[$GroupId] = [PSCustomObject]@{
            GroupId   = $GroupId
            GroupName = $(if ($GroupName) { $GroupName } else { $GroupId })
            Roles     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        }
    }
    $null = $script:roleAssignmentGroupMap[$GroupId].Roles.Add($RoleName)
}
function Add-UniqueMapValue {
    param(
        [Parameter(Mandatory)][hashtable]$Map,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Key,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value
    )
    if (-not $Key -or -not $Value) { return }
    if (-not $Map.ContainsKey($Key)) {
        $Map[$Key] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    }
    $null = $Map[$Key].Add($Value)
}
function Get-GroupMembershipLabel {
    param(
        [Parameter(Mandatory)][string]$UserId,
        [Parameter(Mandatory)]$GroupTarget
    )
    $gname = [string]$GroupTarget.GroupName
    $gid = [string]$GroupTarget.GroupId
    $label = $gname
    if ($script:groupAccessPackageMap.ContainsKey($gid) -and $script:userAccessPackageMap.ContainsKey($UserId)) {
        $matched = @($script:groupAccessPackageMap[$gid] | Where-Object {
                $script:userAccessPackageMap[$UserId].Contains($_)
            } | ForEach-Object { $packageNames[$_] } | Sort-Object -Unique)
        if ($matched.Count) { $label = "{0} [Access Package: {1}]" -f @($gname, ($matched -join ', ')) }
    }
    $script:membershipLabelGroupId[$label] = $gid
    $label
}
function Format-GroupList {
    param([Parameter(Mandatory)]$RawLabels)
    if (@($RawLabels).Count -eq 0) { return '' }
    $plain = [System.Collections.Generic.List[string]]::new()
    $pkgs = [System.Collections.Generic.SortedDictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($l in $RawLabels) {
        if ($l -match '^(.+?)\s+\[Access Package:\s*(.+?)\]\s*$') {
            $bare = $matches[1].Trim()
            foreach ($pkg in ($matches[2].Trim() -split ',')) {
                $pkg = $pkg.Trim()
                if (-not $pkgs.ContainsKey($pkg)) {
                    $pkgs[$pkg] = [System.Collections.Generic.List[string]]::new()
                }
                if (-not $pkgs[$pkg].Contains($bare)) { $null = $pkgs[$pkg].Add($bare) }
            }
        } elseif (-not $plain.Contains($l)) { $null = $plain.Add($l) }
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($g in ($plain | Sort-Object)) { $null = $lines.Add($g) }
    if ($pkgs.Count) {
        if ($plain.Count) { $null = $lines.Add('') }
        foreach ($pkg in $pkgs.Keys) {
            $null = $lines.Add("[Access Package: ${pkg}]:")
            foreach ($g in ($pkgs[$pkg] | Sort-Object)) { $null = $lines.Add("   $g") }
        }
    }
    $lines -join "`n"
}
# Role-granting = the group holds an Entra role (active or eligible) or any Azure access; other memberships come only from -NamingPrefix discovery.
function Get-UserGroupColumns {
    param([Parameter(Mandatory)][string]$UserId)
    $roleLabels = [System.Collections.Generic.List[string]]::new()
    $prefixLabels = [System.Collections.Generic.List[string]]::new()
    if ($script:userMembershipMap.ContainsKey($UserId)) {
        foreach ($l in $script:userMembershipMap[$UserId]) {
            $gid = [string]$script:membershipLabelGroupId[$l]
            $grants = -not $gid -or ($script:roleAssignmentGroupMap.ContainsKey($gid) -and $script:roleAssignmentGroupMap[$gid].Roles.Count) -or $azureGroupAccessMap.ContainsKey($gid)
            if ($grants) { $null = $roleLabels.Add($l) } else { $null = $prefixLabels.Add($l) }
        }
    }
    [PSCustomObject]@{
        Role   = $(if ($roleLabels.Count) { Format-GroupList -RawLabels $roleLabels } else { '' })
        Prefix = $(if ($prefixLabels.Count) { Format-GroupList -RawLabels $prefixLabels } else { '' })
    }
}
# --- Dynamic-membership detection --- PIM for Groups CANNOT be enabled on a dynamic group; the PIM endpoints answer "[ResourceTypeNotSupported] : Resource type not supported for onboarding". Checking membership type first skips those calls entirely (and the retry storm they caused).
function Set-GroupDetail {
    param($Group)
    $id = [string]$Group.Id
    $script:groupIsDynamicCache[$id] = (Get-PropertyValue $Group 'groupTypes') -contains 'DynamicMembership' -or -not [string]::IsNullOrWhiteSpace((Get-PropertyValue $Group 'membershipRule'))
    $script:groupDetailCache[$id] = [pscustomobject]@{
        Name = Coalesce $Group.DisplayName $id
        RoleAssignable = $(if (Get-PropertyValue $Group 'isAssignableToRole') { 'Yes' } else { 'No' })
        ManagementRestricted = 'Unknown'
    }
}
function Set-GroupProtectionDetail {
    param($Group)
    $id = [string](Coalesce (Get-PropertyValue $Group 'id') (Get-PropertyValue $Group 'Id'))
    if (-not $id) { return }
    $name = [string](Coalesce (Get-PropertyValue $Group 'displayName') (Get-PropertyValue $Group 'DisplayName') $id)
    $roleAssignable = if (-not (Test-PropertyPresent $Group 'isAssignableToRole')) {
        'Unknown'
    } elseif ((Get-PropertyValue $Group 'isAssignableToRole') -eq $true) {
        'Yes'
    } else {
        'No'
    }
    $managementRestricted = if (-not (Test-PropertyPresent $Group 'isManagementRestricted')) {
        'Unknown'
    } elseif ((Get-PropertyValue $Group 'isManagementRestricted') -eq $true) {
        'Yes'
    } else {
        'No'
    }
    $script:groupDetailCache[$id] = [pscustomobject]@{
        Name                 = $name
        RoleAssignable       = $roleAssignable
        ManagementRestricted = $managementRestricted
    }
}
function Read-GroupProtectionData {
    param([string[]]$GroupIds)
    $ids = @($GroupIds | Where-Object { $_ } | Sort-Object -Unique)
    $requests = @(foreach ($id in $ids) {
            @{ Key = $id; Url = "/groups/${id}?`$select=id,displayName,isAssignableToRole,isManagementRestricted" }
        })
    $responses = Get-GraphBatchResponseMap -RequestItems $requests -ApiVersion beta -Activity 'Group management protection'
    foreach ($id in $ids) {
        $response = if ($responses.ContainsKey($id)) { $responses[$id] } else { $null }
        if ($response -and [int](Get-PropertyValue $response 'status') -eq 200) {
            Set-GroupProtectionDetail (Get-PropertyValue $response 'body')
        } elseif (-not $script:groupDetailCache.ContainsKey($id)) {
            $script:groupDetailCache[$id] = [pscustomobject]@{
                Name = $id
                RoleAssignable = 'Unknown'
                ManagementRestricted = 'Unknown'
            }
        }
        if ((Get-GroupProtectionStatus -GroupId $id) -eq 'Unknown') {
            Write-CollectionFailure "Group $id management protection could not be determined; isAssignableToRole or isManagementRestricted was unavailable."
        }
    }
}
function Get-GroupProtectionStatus {
    param([Parameter(Mandatory)][string]$GroupId)
    $detail = Get-GroupDetail -GroupId $GroupId
    if ($detail.RoleAssignable -eq 'Yes' -or $detail.ManagementRestricted -eq 'Yes') { return 'Protected' }
    if ($detail.RoleAssignable -eq 'No' -and $detail.ManagementRestricted -eq 'No') { return 'Unprotected' }
    'Unknown'
}
function Test-GroupIsDynamic {
    param([Parameter(Mandatory)][string]$GroupId)
    $script:groupIsDynamicCache[$GroupId]
}
function Read-GroupMembers {
    param([string[]]$GroupIds)
    $missing = @($GroupIds | Where-Object {
            -not $script:groupMemberUserMap.ContainsKey($_) -and -not $script:groupMemberFailureCache.Contains($_)
        })
    if ($script:phase) {
        $script:phase.Hits += $GroupIds.Count - $missing.Count
        $script:phase.Misses += $missing.Count
    }
    for ($offset = 0; $offset -lt $missing.Count; $offset += $BatchSize) {
        $ids = $missing[$offset..([math]::Min($offset + $BatchSize, $missing.Count) - 1)]
        $requests = foreach ($id in $ids) {
            @{ Key = $id; Url = "/groups/$id/transitiveMembers?`$select=id&`$top=999" }
        }
        $responses = Get-GraphBatchResponseMap -RequestItems @($requests) -ApiVersion v1.0 -Activity 'Transitive members'
        foreach ($id in $ids) {
            $r = $responses[$id]
            if (-not $r -or $r.status -ne 200 -or $null -eq $r.body['value']) {
                $groupFailures.Add($id)
                $null = $script:groupMemberFailureCache.Add($id)
                if ($r -and $r.status -eq 200) { Write-CollectionFailure "Missing membership collection for $id." }
                continue
            }
            $users = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $sps = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            if ($script:phase -and $r.body.value.Count -gt $script:phase.Size) {
                $script:phase.Size = $r.body.value.Count
                $script:phase.Largest = $id
            }
            $valid = $true
            foreach ($member in $r.body.value) {
                if (-not $member['id'] -or -not $member['@odata.type']) { $valid = $false; break }
                switch ($member['@odata.type']) {
                    '#microsoft.graph.user' { $null = $users.Add($member.id) }
                    '#microsoft.graph.servicePrincipal' { $null = $sps.Add($member.id) }
                }
            }
            if (-not $valid) {
                $groupFailures.Add($id)
                $null = $script:groupMemberFailureCache.Add($id)
                Write-CollectionFailure "Transitive membership for $id is missing object IDs or types."
                continue
            }
            # Cache a successful empty set, never an interrupted enumeration.
            $script:groupMemberUserMap[$id] = $users
            $script:groupSpMemberMap[$id] = $sps
        }
    }
}
# --- PIM for Groups detection --- Uses the *Schedules endpoints and IGNORES assignmentType 'Assigned'. assignmentScheduleInstances also returns PERMANENT members, so testing instances made every group with any member score Yes. Only an eligibility schedule, or an assignment actually ACTIVATED through PIM, proves PIM for Groups is in use. Cached: both group sheets ask about the same groups.
function Read-GroupPim {
    param([string[]]$GroupIds)
    $ids = @($GroupIds | Where-Object { -not $script:pimGroupEnabledCache.ContainsKey($_) })
    if (-not $ids.Count) { return }
    $metadata = @(foreach ($id in $ids) {
            if (-not $script:groupDetailCache.ContainsKey($id)) {
                @{ Key = $id; Url = "/groups/${id}?`$select=$groupProperties" }
            }
        })
    $details = Get-GraphBatchResponseMap $metadata v1.0 'Group properties'
    foreach ($id in $details.Keys) {
        if ($details[$id].status -eq 200) { Set-GroupDetail $details[$id].body }
    }
    $eligibility = @(foreach ($id in $ids) {
            if ($script:groupIsDynamicCache[$id]) {
                $script:pimGroupEnabledCache[$id] = $false
            } else {
                @{ Key = $id; Url = "$groupPimPath/eligibilitySchedules?`$filter=groupId eq '$id'&`$expand=principal" }
            }
        })
    $schedules = Get-GraphBatchResponseMap $eligibility v1.0 'PIM eligibility schedules'
    $assignments = @(foreach ($request in $eligibility) {
            $id = $request.Key
            $r = $schedules[$id]
            $script:pimGroupEnabledCache[$id] = $null
            if ($r -and $r.status -eq 200) {
                $script:pimGroupEnabledCache[$id] = $false
                foreach ($entry in $r.body.value) {
                    $principalId = [string](Get-PrincipalId $entry)
                    if ($entry['accessId'] -eq 'owner') {
                        Add-UniqueMapValue -Map $script:groupEligibleOwners -Key $id -Value $principalId
                    } elseif (-not $entry['accessId'] -or $entry.accessId -eq 'member') {
                        $script:pimGroupEnabledCache[$id] = $true
                        if ((Get-PrincipalType $entry) -eq 'group') {
                            Add-UniqueMapValue -Map $script:groupPimEligibleGroupMap -Key $id -Value $principalId
                        } else {
                            Add-UniqueMapValue -Map $script:groupPimEligibleMemberMap -Key $id -Value $principalId
                        }
                    }
                }
            }
            if (-not $script:pimGroupEnabledCache[$id]) {
                @{ Key = $id; Url = "$groupPimPath/assignmentSchedules?`$filter=groupId eq '$id'&`$select=accessId,assignmentType" }
            }
        })
    $activeSchedules = Get-GraphBatchResponseMap $assignments v1.0 'PIM assignment schedules'
    foreach ($request in $assignments) {
        $id = $request.Key
        $r = $activeSchedules[$id]
        if (-not $r -or $r.status -ne 200) {
            $script:pimGroupEnabledCache[$id] = $null
            continue
        }
        foreach ($entry in $r.body.value) {
            if ($entry.accessId -eq 'member' -and $entry['assignmentType'] -ne 'Assigned') {
                $script:pimGroupEnabledCache[$id] = $true
                break
            }
        }
    }
}
# --- PIM-for-Groups eligible MEMBER user ids for a group (users who can activate standing membership) ---
function Get-GroupPimEligibleMemberIds {
    param([Parameter(Mandatory)][string]$GroupId)
    if ($script:groupPimEligibleMemberMap.ContainsKey($GroupId)) { $script:groupPimEligibleMemberMap[$GroupId] }
}
function Get-GroupMemberUpns {
    param([Parameter(Mandatory)][string]$GroupId)
    if ($script:groupMemberUpnCache.ContainsKey($GroupId)) { return $script:groupMemberUpnCache[$GroupId] }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $script:groupMemberUserMap[$GroupId]) {
        if ($bulkUserLookup.ContainsKey($id)) {
            $upn = [string]$bulkUserLookup[$id]['userPrincipalName']
            if ($upn) { $names.Add($upn) }
        }
    }
    $out = ($names | Sort-Object -Unique) -join "`n"
    $script:groupMemberUpnCache[$GroupId] = $out
    $out
}
function Read-GroupReportData {
    param([string[]]$GroupIds)
    $requests = @(foreach ($id in $GroupIds) {
            @{ Key = "owners-$id"; Url = "/groups/$id/owners?`$select=id,displayName,userPrincipalName" }
            @{ Key = "nested-$id"; Url = "/groups/$id/members/microsoft.graph.group?`$select=id,displayName&`$count=true&`$top=999" }
            if ($script:pimGroupEnabledCache[$id]) {
                foreach ($kind in 'eligibilityScheduleInstances', 'assignmentScheduleInstances') {
                    @{ Key = "$kind-$id"; Url = "$groupPimPath/${kind}?`$filter=groupId eq '$id'" }
                }
                @{ Key = "policy-$id"; Url = "/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '$id' and scopeType eq 'Group'" }
            }
        })
    $script:groupReport = Get-GraphBatchResponseMap $requests v1.0 'Group owners, nested groups and PIM'
    $rules = @(foreach ($id in $GroupIds) {
            $policy = $script:groupReport["policy-$id"]
            if (-not $policy -or $policy.status -ne 200) { continue }
            $member = $policy.body.value | Where-Object { $_.roleDefinitionId -eq 'member' } | Select-Object -First 1
            if ($member -and $member.policyId) {
                @{ Key = "rules-$id"; Url = "/policies/roleManagementPolicies/$($member.policyId)/rules" }
            }
        })
    $script:groupRules = Get-GraphBatchResponseMap $rules v1.0 'Group policy rules'
}
# ${Kind} MUST be delimited: PowerShell accepts '?' as part of a variable name, so "$Kind?`$filter=" parses as the variable $Kind? and throws under Set-StrictMode. Active membership excludes open-ended assignmentType 'Assigned' - assignmentScheduleInstances returns PERMANENT members too, which previously listed ordinary members as PIM-active.
function Get-PimGroupMemberUpns {
    param(
        [Parameter(Mandatory)][string]$GroupId,
        [ValidateSet('assignmentScheduleInstances', 'eligibilityScheduleInstances')][string]$Kind
    )
    $names = [System.Collections.Generic.List[string]]::new()
    $response = $script:groupReport["$Kind-$GroupId"]
    if ($response -and $response.status -eq 200) {
        foreach ($item in $response.body.value) {
            if (([string](Get-PropertyValue $item 'accessId')) -ine 'member') { continue }
            if ($Kind -eq 'assignmentScheduleInstances' -and ([string](Get-PropertyValue $item 'assignmentType')) -ieq 'Assigned' -and -not (Get-PropertyValue $item 'endDateTime')) { continue }
            $id = [string](Get-PropertyValue $item 'principalId')
            if ($id -and $bulkUserLookup.ContainsKey($id)) {
                $upn = [string](Get-PropertyValue $bulkUserLookup[$id] 'userPrincipalName')
                if ($upn) { $null = $names.Add($upn) }
            }
        }
    }
    ($names | Sort-Object -Unique) -join "`n"
}
# Needs AuditLog.Read.All plus Reports Reader, Security Reader or Global Reader for the signed-in account.
function Get-AuthMethodsMap {
    param([string[]]$UserIds)
    $map = @{}
    foreach ($uid in $UserIds) {
        if ($registrationMethods.ContainsKey($uid)) { $map[$uid] = $registrationMethods[$uid] }
    }
    $allDenied = $registrationError -match '403|Forbidden|Authorization_RequestDenied'
    [PSCustomObject]@{
        Map    = $map
        Denied = $allDenied
        Status = $(if ($allDenied) {
                'not readable (403): the signed-in account needs Reports Reader, Security Reader or Global Reader'
            } elseif ($registrationError) {
                "not readable: $registrationError"
            } else {
                "read for $($map.Count) of $(@($UserIds).Count) privileged account(s)"
            })
    }
}
function Get-PhishingResistantStatus {
    param(
        $Methods,
        [bool]$IsGuest,
        [bool]$Denied
    )
    if ($IsGuest) { return 'n/a (guest)' }
    if ($null -eq $Methods) { return $(if ($Denied) { 'Unknown (403)' } else { 'Unknown' }) }
    if (@($Methods | Where-Object { $PhishingResistantMethods -contains $_ }).Count) { 'Yes' } else { 'No' }
}
# --- PIM for Groups policy detail --- Enabled comes from Read-GroupPim; the policy is read ONLY to fill Max activation / Justification once PIM is proven in use.
# Rule lookup MUST index [0]: "if ($rule = @($rules|Where-Object{..}|Select-Object -First 1))" made $rule a ONE-ELEMENT ARRAY, so Get-PropertyValue inspected the array's own members (Length/Count) and returned null - Max activation stayed blank and the Justification -match ran over an empty collection, emitting a fabricated 'No' on every row. JustificationRequired is left BLANK when the rule cannot be resolved, so a missing reading is never shown as a real 'No'.
function Get-PimGroupPolicyDetail {
    param([Parameter(Mandatory)][string]$GroupId)
    if ($script:pimGroupPolicyCache.ContainsKey($GroupId)) { return $script:pimGroupPolicyCache[$GroupId] }
    $out = [PSCustomObject]@{ Enabled = 'No'; MaxActivation = ''; JustificationRequired = '' }
    if (Test-GroupIsDynamic -GroupId $GroupId) {
        $out.Enabled = 'No (dynamic)'
        $script:pimGroupPolicyCache[$GroupId] = $out
        return $out
    }  # dynamic groups cannot be onboarded to PIM for Groups at all
    if ($null -eq $script:pimGroupEnabledCache[$GroupId]) { $out.Enabled = 'Unknown' }
    if ($script:pimGroupEnabledCache[$GroupId]) {
        $out.Enabled = 'Yes'
        $assignment = $null
        foreach ($apiVersion in @('v1.0', 'beta')) {
            try {
                $all = @(if ($apiVersion -eq 'v1.0') {
                        $r = $script:groupReport["policy-$GroupId"]
                        if ($r -and $r.status -eq 200) { $r.body.value }
                    } else {
                        Get-GraphCollection -Uri "https://graph.microsoft.com/$apiVersion/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '$GroupId' and scopeType eq 'Group'" -Activity "PIM policy assignment $GroupId" -Quiet
                    })
                $assignment = $all | Where-Object {
                        ([string](Get-PropertyValue $_ 'roleDefinitionId')) -ieq 'member'
                    } | Select-Object -First 1
                if (-not $assignment -and $all.Count) { $assignment = $all[0] }
                if ($assignment) { break }
            } catch {
                Write-Warning "PIM policy assignment lookup failed for ${GroupId}: $($_.Exception.Message)"
            }
        }
        if ($assignment) {
            $policyId = [string](Get-PropertyValue $assignment 'policyId')
            if ($policyId) {
                $rules = @()
                # $expand=rules can return a policy with NO rules collection on some tenants, so the dedicated /rules child endpoint is tried first.
                foreach ($attempt in @(@{
                            V = 'v1.0'
                            U = "policies/roleManagementPolicies/${policyId}/rules"
                        }, @{
                            V = 'beta'
                            U = "policies/roleManagementPolicies/${policyId}/rules"
                        }, @{
                            V = 'v1.0'
                            U = "policies/roleManagementPolicies/${policyId}?`$expand=rules"
                        }, @{
                            V = 'beta'
                            U = "policies/roleManagementPolicies/${policyId}?`$expand=rules"
                        })) {
                    try {
                        $cached = $script:groupRules["rules-$GroupId"]
                        $resp = if ($cached -and $cached.status -eq 200 -and $attempt.V -eq 'v1.0' -and $attempt.U.EndsWith('/rules')) {
                            $cached.body
                        } else {
                            Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/$($attempt.V)/$($attempt.U)" -ErrorAction Stop
                        }
                        $rules = @(Get-PropertyValue $resp 'value')
                        if (-not $rules.Count) { $rules = @(Get-PropertyValue $resp 'rules') }
                        if ($rules.Count) { break }
                    } catch {
                        Write-Warning "PIM policy rule lookup failed for ${GroupId} ($($attempt.V) $($attempt.U)): $($_.Exception.Message)"
                    }
                }
                if ($rules.Count) {
                    $expRule = $rules | Where-Object {
                            ([string](Get-PropertyValue $_ 'id')) -eq 'Expiration_EndUser_Assignment'
                        } | Select-Object -First 1
                    if ($expRule) {
                        $out.MaxActivation = [string](Coalesce (Get-PropertyValue $expRule 'maximumDuration') (Get-NestedProp $expRule 'additionalProperties' 'maximumDuration'))
                    }
                    $enaRule = $rules | Where-Object {
                            ([string](Get-PropertyValue $_ 'id')) -eq 'Enablement_EndUser_Assignment'
                        } | Select-Object -First 1
                    if ($enaRule) {
                        $enabledRules = @(Get-PropertyValue $enaRule 'enabledRules')
                        if (-not $enabledRules.Count) {
                            $enabledRules = @(Get-NestedProp $enaRule 'additionalProperties' 'enabledRules')
                        }
                        $out.JustificationRequired = if (($enabledRules -join ',') -match 'Justification') { 'Yes' } else { 'No' }
                    }
                } else {
                    Write-CollectionFailure "PIM policy rules could not be read for group ${GroupId}: Max activation / Justification left blank rather than guessed."
                }
            } else {
                Write-CollectionFailure "PIM policy rules could not be read for group ${GroupId}: the member policy ID was missing."
            }
        } else {
            Write-CollectionFailure "PIM policy assignment could not be read for group ${GroupId}."
        }
    }
    $script:pimGroupPolicyCache[$GroupId] = $out
    $out
}
# --- Conditional Access exclusion lookup for a report user (joined active policy names) ---
function Get-UserCaExclusions {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$UserId)
    if ($UserId -and $script:userCaExclusionMap.ContainsKey($UserId)) {
        (@($script:userCaExclusionMap[$UserId]) | Sort-Object -Unique) -join "`n"
    } else { '' }
}
# --- Entra assignment window --- 'Assigned' covers both permanent and admin-assigned time-bound actives; only the schedule's expiration tells them apart.
function Get-EntraAssignmentWindow {
    param($Assignment)
    $exp = Get-Path $Assignment 'ScheduleInfo.Expiration'
    $type = [string](Get-PropertyValue $exp 'Type')
    if (-not $type -or $type -ieq 'noExpiration') { return 'permanent' }
    $end = Get-PropertyValue $exp 'EndDateTime'
    if (-not $end) {
        $dur = [string](Get-PropertyValue $exp 'Duration')
        $start = Get-Path $Assignment 'ScheduleInfo.StartDateTime'
        if ($dur -and $start) {
            try { $end = ([datetime]$start).Add([System.Xml.XmlConvert]::ToTimeSpan($dur)) } catch { $end = $null }
        }
    }
    if ($end) {
        try {
            return "time-bound until $(([datetime]$end).ToString('yyyy-MM-dd'))"
        } catch {
            Write-Verbose "Unparseable schedule end '$end'"
        }
    }
    'time-bound'
}
function Get-SeverityForWindow {
    param(
        [string]$Window,
        [string]$RoleName
    )
    if ($Window -ne 'permanent') { 'Medium' } elseif ((Get-Risk $RoleName) -eq 'Tier0') { 'Critical' } else { 'High' }
}
function Get-Tier0PolicyIssues {
    param($Summary)
    $issues = [System.Collections.Generic.List[object]]::new()
    foreach ($control in @(@{
                Name     = 'MFA on activation'
                Value    = $Summary.MfaRequired
                Required = 'Yes'
                CheckId  = 'TIER0-PIM-MFA'
                Severity = 'High'
            }, @{
                Name     = 'Justification on activation'
                Value    = $Summary.JustificationRequired
                Required = 'Yes'
                CheckId  = 'TIER0-PIM-JUSTIFICATION'
                Severity = 'High'
            }, @{
                Name     = 'Ticketing on activation'
                Value    = $Summary.TicketingRequired
                Required = 'Yes'
                CheckId  = 'TIER0-PIM-TICKETING'
                Severity = 'Medium'
            })) {
        if ($control.Value -eq 'No') {
            $null = $issues.Add([PSCustomObject]@{
                    CheckId     = $control.CheckId
                    Severity    = $control.Severity
                    Detail      = "$($control.Name) is not required by the Tier 0 role PIM policy."
                    Remediation = "Require $($control.Name.ToLowerInvariant()) before activation."
                })
        }
    }
    if ([string]$Summary.PermanentEligibleAllowed -like 'Yes*') {
        $null = $issues.Add([PSCustomObject]@{
                CheckId     = 'TIER0-PIM-PERMANENT-ELIGIBLE'
                Severity    = 'High'
                Detail      = "The Tier 0 role PIM policy permits permanent eligible assignments ($($Summary.PermanentEligibleAllowed))."
                Remediation = 'Require expiration for administrator and end-user eligible assignments.'
            })
    }
    if ([string]$Summary.PermanentActiveAllowed -like 'Yes*') {
        $null = $issues.Add([PSCustomObject]@{
                CheckId     = 'TIER0-PIM-PERMANENT-ACTIVE'
                Severity    = 'Critical'
                Detail      = "The Tier 0 role PIM policy permits permanent active assignments ($($Summary.PermanentActiveAllowed))."
                Remediation = 'Require expiration for administrator and end-user active assignments.'
            })
    }
    $issues
}
# CIS 5.3.4/5.3.5, ZTA 21817 and CISA MS.AAD.7.6 ask for approval on these two roles only.
function Get-Tier0ApprovalIssue {
    param(
        [string]$RoleName,
        [string]$ApprovalRequired,
        [string]$Approvers
    )
    if ($RoleName -notin 'Global Administrator', 'Privileged Role Administrator') { return }
    $detail = if ($ApprovalRequired -eq 'No') {
        'Activation does not require approval.'
    } elseif ($ApprovalRequired -eq 'Yes' -and -not $Approvers) {
        'Activation requires approval, but no approver is set.'
    }
    if ($detail) {
        [PSCustomObject]@{
            CheckId     = 'TIER0-PIM-APPROVAL'
            Severity    = 'Medium'
            Detail      = $detail
            Remediation = 'Require approval to activate, with at least one approver who does not hold the role.'
        }
    }
}
# Default recipients are the role's own admins, whose accounts should be unlicensed (CIS 1.1.4) and so have no mailbox.
function Get-Tier0NotificationIssue {
    param($Policy)
    if (-not $Policy) { return }
    $rules = @(Get-NestedProp $Policy 'Policy' 'Rules')
    $failed = @(foreach ($ruleId in 'Notification_Admin_Admin_Eligibility', 'Notification_Admin_Admin_Assignment', 'Notification_Admin_EndUser_Assignment') {
            $rule = Get-PolicyRuleById $rules $ruleId
            if (-not $rule) { continue }
            $level = Get-PolicyAdditionalValue $rule 'notificationLevel'
            $recipients = Get-PolicyAdditionalValue $rule 'notificationRecipients'
            if (-not $level -or [string]$level.Value -ieq 'None') {
                "$ruleId (notifications off)"
            } elseif (-not $recipients -or -not @($recipients.Value | Where-Object { $_ }).Count) {
                "$ruleId (no explicit recipient)"
            }
        })
    if ($failed.Count) {
        [PSCustomObject]@{
            CheckId     = 'TIER0-PIM-NOTIFICATIONS'
            Severity    = 'Medium'
            Detail      = "Alerts for eligible assignment, active assignment or activation do not reach a monitored mailbox: $($failed -join '; '). Default recipients are the role's own admins, whose accounts should be unlicensed and so have no mailbox."
            Remediation = 'Add a monitored mailbox (for example the SOC) as an additional recipient on these notification rules.'
        }
    }
}
function Get-PolicyAdditionalValue {
    param(
        $Rule,
        [string]$Name
    )
    $additional = Get-PropertyValue $Rule 'AdditionalProperties'
    if ($null -eq $additional) { return $null }
    if ($additional -is [System.Collections.IDictionary]) {
        foreach ($key in $additional.Keys) {
            if ([string]$key -ieq $Name) { return [PSCustomObject]@{ Found = $true; Value = $additional[$key] } }
        }
    } else {
        $property = $additional.PSObject.Properties | Where-Object { $_.Name -ieq $Name } | Select-Object -First 1
        if ($property) { return [PSCustomObject]@{ Found = $true; Value = $property.Value } }
    }
    $null
}
function Get-PolicyRuleById {
    param(
        $Rules,
        [string]$RuleId
    )
    $found = @($Rules | Where-Object { [string](Get-PropertyValue $_ 'Id') -ieq $RuleId })
    if ($found.Count) { $found[0] } else { $null }
}
function Get-PolicyRequirement {
    param(
        $Rules,
        [string]$RuleId,
        [string]$ValueName
    )
    $rule = Get-PolicyRuleById $Rules $RuleId
    $setting = Get-PolicyAdditionalValue $rule $ValueName
    if (-not $setting -or $null -eq $setting.Value) { return 'Unknown' }
    if ([bool]$setting.Value) { 'Yes' } else { 'No' }
}
function Get-PermanentAssignmentPolicy {
    param(
        $Rules,
        [string[]]$RuleIds
    )
    $allowedBy = [System.Collections.Generic.List[string]]::new()
    $read = 0
    foreach ($ruleId in $RuleIds) {
        $rule = Get-PolicyRuleById $Rules $ruleId
        $setting = Get-PolicyAdditionalValue $rule 'isExpirationRequired'
        if (-not $setting -or $null -eq $setting.Value) { continue }
        $read++
        if (-not [bool]$setting.Value) {
            $caller = if ($ruleId -like 'Expiration_Admin_*') { 'Admin' } else { 'End user' }
            $null = $allowedBy.Add($caller)
        }
    }
    if ($allowedBy.Count) { return "Yes ($($allowedBy -join ', '))" }
    if ($read) { 'No' } else { 'Unknown' }
}
function Get-RolePolicySummary {
    param($Policy)
    if (-not $Policy) {
        return [PSCustomObject]@{
            MfaRequired              = 'Not Configured'
            JustificationRequired    = 'Not Configured'
            TicketingRequired        = 'Not Configured'
            PermanentEligibleAllowed = 'Not Configured'
            PermanentActiveAllowed   = 'Not Configured'
            Notifications            = 'Not Configured'
        }
    }
    $rules = @(Get-NestedProp $Policy 'Policy' 'Rules')
    $enablement = Get-PolicyRuleById $rules 'Enablement_EndUser_Assignment'
    $enabled = Get-PolicyAdditionalValue $enablement 'enabledRules'
    $enabledRules = @()
    if ($enabled -and $null -ne $enabled.Value) { $enabledRules = @($enabled.Value) }
    $hasEnablement = [bool]$enablement -and [bool]$enabled
    $notifications = [System.Collections.Generic.List[string]]::new()
    foreach ($rule in @($rules | Where-Object {
                [string](Get-PropertyValue $_ 'Id') -like 'Notification_*_*'
            })) {
        $id = [string](Get-PropertyValue $rule 'Id')
        $level = Get-PolicyAdditionalValue $rule 'notificationLevel'
        $defaults = Get-PolicyAdditionalValue $rule 'isDefaultRecipientsEnabled'
        $recipients = Get-PolicyAdditionalValue $rule 'notificationRecipients'
        $levelText = if ($level) { [string]$level.Value } else { 'Unknown' }
        $defaultText = if ($defaults -and $null -ne $defaults.Value) {
            if ([bool]$defaults.Value) { 'Yes' } else { 'No' }
        } else { 'Unknown' }
        $recipientText = if ($recipients -and @($recipients.Value).Count) {
            (@($recipients.Value | ForEach-Object {
                    $name = Get-PropertyValue $_ 'userPrincipalName'
                    if (-not $name) { $name = Get-PropertyValue $_ 'groupName' }
                    if (-not $name) { $name = [string]$_ }
                    $name
                } | Where-Object { $_ }) -join ', ')
        } else { 'none' }
        $null = $notifications.Add("$id = $levelText; default recipients = $defaultText; explicit recipients = $recipientText")
    }
    [PSCustomObject]@{
        MfaRequired              = $(if ($hasEnablement) {
                if (@($enabledRules | Where-Object { $_ -ieq 'MultiFactorAuthentication' }).Count) { 'Yes' } else { 'No' }
            } else { 'Unknown' })
        JustificationRequired    = $(if ($hasEnablement) {
                if (@($enabledRules | Where-Object { $_ -ieq 'Justification' }).Count) { 'Yes' } else { 'No' }
            } else { 'Unknown' })
        TicketingRequired        = $(if ($hasEnablement) {
                if (@($enabledRules | Where-Object {
                            $_ -ieq 'Ticketing' -or $_ -ieq 'TicketingInformation'
                        }).Count) { 'Yes' } else { 'No' }
            } else { 'Unknown' })
        PermanentEligibleAllowed = (Get-PermanentAssignmentPolicy $rules @('Expiration_Admin_Eligibility'))
        PermanentActiveAllowed   = (Get-PermanentAssignmentPolicy $rules @('Expiration_Admin_Assignment', 'Expiration_EndUser_Assignment'))
        Notifications            = $(if ($notifications.Count) { $notifications -join "`n" } elseif ($rules.Count) { 'Unknown' } else { 'Unknown' })
    }
}
function Get-DirectActiveMessage {
    param(
        [string]$Upn,
        [string]$RoleName,
        $Assignment
    )
    "$Upn is directly assigned as ACTIVE ($(Get-EntraAssignmentWindow $Assignment)) to PIM role:$RoleName (make eligible instead)."
}
# --- Findings sheet --- one row per finding; the key set stops a group that appears on both group sheets being reported twice.
function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$CheckId,
        [Parameter(Mandatory)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')][string]$Severity,
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Object,
        [Parameter(Mandatory)][string]$Detail,
        [string]$Remediation = ''
    )
    if ($script:findingKeys.Add("$CheckId|$Object|$Detail")) {
        $null = $script:findingRows.Add([PSCustomObject]@{
                CheckId     = $CheckId
                Severity    = $Severity
                Area        = $Area
                Object      = $Object
                Detail      = $Detail
                Remediation = $Remediation
                References  = $(if ($FindingReferences.ContainsKey($CheckId)) { $FindingReferences[$CheckId] } else { '' })
            })
    }
}
function Get-GroupDetail {
    param([Parameter(Mandatory)][string]$GroupId)
    if ($script:groupDetailCache.ContainsKey($GroupId)) { return $script:groupDetailCache[$GroupId] }
    [PSCustomObject]@{ Name = $GroupId; RoleAssignable = 'Unknown'; ManagementRestricted = 'Unknown' }
}
function Get-OwnerLabel {
    param(
        [string]$Id,
        $Object
    )
    if ($bulkUserLookup.ContainsKey($Id)) {
        $upn = [string](Get-PropertyValue $bulkUserLookup[$Id] 'userPrincipalName')
        if ($upn) { return $upn }
    }
    $type = ([string](Get-PropertyValue $Object '@odata.type')) -replace '^#microsoft\.graph\.', ''
    $name = [string](Coalesce (Get-PropertyValue $Object 'displayName') $Id)
    if ($type) { "$name [$type]" } else { $name }
}
function Get-ApproverLabel {
    param($Approver)
    $approverUserId = [string](Get-PropertyValue $Approver 'userId')
    $approverGroupId = [string](Get-PropertyValue $Approver 'groupId')
    $description = [string](Get-PropertyValue $Approver 'description')
    if ($approverUserId) {
        if ($bulkUserLookup.ContainsKey($approverUserId)) {
            return [string](Coalesce (Get-PropertyValue $bulkUserLookup[$approverUserId] 'userPrincipalName') $description $approverUserId)
        }
        return [string](Coalesce $description $approverUserId)
    }
    if ($approverGroupId) { return "$(Coalesce $description $approverGroupId) [group]" }
    [string](Coalesce $description (([string](Get-PropertyValue $Approver '@odata.type')) -replace '^#microsoft\.graph\.', ''))
}
# Owners change membership without PIM activation or approval, so owning a role-granting group is equivalent to holding its roles.
function Get-GroupOwnerDetail {
    param([Parameter(Mandatory)][string]$GroupId)
    if ($script:groupOwnerCache.ContainsKey($GroupId)) { return $script:groupOwnerCache[$GroupId] }
    $owners, $eligible = @{}, @{}
    $response = $script:groupReport["owners-$GroupId"]
    if ($response -and $response.status -eq 200) {
        foreach ($o in $response.body.value) {
            $id = [string](Get-PropertyValue $o 'id')
            if ($id) { $owners[$id] = Get-OwnerLabel -Id $id -Object $o }
        }
    }
    foreach ($id in $script:groupEligibleOwners[$GroupId]) {
        $eligible[$id] = Get-OwnerLabel -Id $id -Object $null
    }
    $notTier0 = @(@($owners.Keys) + @($eligible.Keys) | Sort-Object -Unique | Where-Object {
            -not ($script:userRoleMap.ContainsKey($_) -and (Get-HighestTier -RoleNames @($script:userRoleMap[$_])) -eq 'Tier0')
        } | ForEach-Object {
            if ($owners.ContainsKey($_)) { $owners[$_] } else { $eligible[$_] }
        } | Sort-Object -Unique)
    $d = [PSCustomObject]@{
        Owners         = @($owners.Values | Sort-Object -Unique)
        EligibleOwners = @($eligible.Values | Sort-Object -Unique)
        NotTier0       = $notTier0
    }
    $script:groupOwnerCache[$GroupId] = $d
    $d
}
# Same Detail text from both group sheets, so Add-Finding reports a group on both sheets once.
function Add-GroupOwnerFinding {
    param(
        [Parameter(Mandatory)][string]$GroupName,
        [Parameter(Mandatory)]$Owner
    )
    if (-not ($Owner.Owners.Count + $Owner.EligibleOwners.Count)) { return $null }
    $parts = @(
        if ($Owner.Owners.Count) { "owners: $($Owner.Owners -join ', ')" }
        if ($Owner.EligibleOwners.Count) { "PIM-eligible owners: $($Owner.EligibleOwners -join ', ')" }
        if ($Owner.NotTier0.Count) { "not Tier 0: $($Owner.NotTier0 -join ', ')" }
    )
    $detail = "Group grants a role and has owners, who can change its membership without PIM activation or approval ($($parts -join '; '))."
    Add-Finding -CheckId 'GROUP-PRIVILEGED-OWNER' -Severity $(if ($Owner.NotTier0.Count) { 'High' } else { 'Medium' }) -Area 'Group owners' -Object $GroupName -Detail $detail -Remediation 'Remove group owners, or limit ownership to Tier 0 administrators and make it PIM-eligible.'
    $detail
}
function Get-NestedGroupNames {
    param([Parameter(Mandatory)][string]$GroupId)
    if ($script:groupNestedCache.ContainsKey($GroupId)) { return $script:groupNestedCache[$GroupId] }
    $names = @()
    $response = $script:groupReport["nested-$GroupId"]
    if ($response -and $response.status -eq 200) {
        # An empty result comes back as the response envelope, which has no id.
        $names = @($response.body.value | Where-Object {
                Get-PropertyValue $_ 'id'
            } | ForEach-Object {
                [string](Coalesce (Get-PropertyValue $_ 'displayName') (Get-PropertyValue $_ 'id'))
            } | Sort-Object -Unique)
    }
    $script:groupNestedCache[$GroupId] = $names
    $names
}
# Same Detail text from both group sheets, so Add-Finding reports a group on both sheets once.
function Add-GroupNestedFinding {
    param(
        [Parameter(Mandatory)][string]$GroupId,
        [Parameter(Mandatory)][string]$GroupName,
        [string[]]$Nested
    )
    if (-not @($Nested | Where-Object { $_ }).Count) { return $null }
    $entraRoles = @(@(if ($script:groupActiveRoleMap.ContainsKey($GroupId)) { $script:groupActiveRoleMap[$GroupId] }) + @(if ($script:groupEligibleRoleMap.ContainsKey($GroupId)) { $script:groupEligibleRoleMap[$GroupId] }))
    $azure = if ($azureGroupAccessMap.ContainsKey($GroupId)) { $azureGroupAccessMap[$GroupId] } else { $null }
    if (-not $entraRoles.Count -and -not $azure) { return $null }
    $tier0 = @($entraRoles | Where-Object { (Get-Risk $_) -eq 'Tier0' }).Count -or ($azure -and (Get-AzureTier -Pairs @(@($azure.Permanent) + @($azure.Eligible) + @($azure.Active))) -eq 'Azure Tier 0')
    $detail = "Group grants a role and contains nested groups; whoever manages a nested group (its owners, Groups Administrators) controls who inherits that access: $($Nested -join ', ')."
    Add-Finding -CheckId 'GROUP-NESTED' -Severity $(if ($tier0) { 'High' } else { 'Medium' }) -Area 'Nested groups' -Object $GroupName -Detail $detail -Remediation 'Add members directly to the group (preferably as PIM-eligible members) and remove the nested groups.'
    $detail
}
# An activated PIM role ALSO materialises in roleAssignments, so a pair already proven PIM is not permanent.
function Get-AzurePermanentPairs {
    param([Parameter(Mandatory)]$Access)
    $records = @(Get-PropertyValue $Access 'PermanentRecords')
    if ($records.Count) {
        $pimOrigins = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($id in @(Get-PropertyValue $Access 'PimOriginAssignmentIds')) {
            if ($id) { $null = $pimOrigins.Add([string]$id) }
        }
        return @($records | Where-Object {
                $assignmentId = [string](Get-PropertyValue $_ 'AssignmentId')
                -not $assignmentId -or -not $pimOrigins.Contains($assignmentId)
            } | ForEach-Object { [string](Get-PropertyValue $_ 'Pair') } | Where-Object { $_ } | Sort-Object -Unique)
    }
    @($Access.Permanent | Sort-Object -Unique)
}
# Transitive members minus time-bound active members = members who never have to activate.
function Get-PermanentGroupMembers {
    param(
        [AllowEmptyString()][string]$Members,
        [AllowEmptyString()][string]$ActiveMembers
    )
    $act = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ActiveMembers -split "`n" | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
    @($Members -split "`n" | Where-Object { $_ -and -not $act.Contains($_) })
}
# Standing = privileged access that needs no PIM activation: direct active Entra roles, membership of a group with an active Entra role,
# or a privileged Azure role that is not PIM-eligible.
function Test-UserHasStandingAccess {
    param([Parameter(Mandatory)][string]$UserId)
    if ($script:directActiveAssignments.ContainsKey($UserId) -and @($script:directActiveAssignments[$UserId]).Count) { return $true }
    if ($script:standingGroupUsers.Contains($UserId)) { return $true }
    foreach ($p in @(if ($script:userAzureAccessMap.ContainsKey($UserId)) { $script:userAzureAccessMap[$UserId] })) {
        if ($AzurePrivilegedRoleArray -contains ($p -split ' @ ')[0] -and $p -notmatch 'PIM eligible|PIM-eligible member') { return $true }
    }
    $false
}
# --- Excel column-width helpers and sheet width presets ---
function Split-LongCells {
    param([object[]]$Rows, [string]$Sheet)
    $rowNumber = 1
    foreach ($row in $Rows) {
        $rowNumber++
        foreach ($column in $row.PSObject.Properties) {
            $text = $column.Value
            if ($text -isnot [string] -or $text.Length -le 32767) { continue }
            # Keep the worksheet shape and preserve the entire value, including large group member lists.
            $column.Value = "See Long values: $Sheet row $rowNumber, $($column.Name)"
            $part = 0
            while ($text.Length) {
                $length = [math]::Min(32767, $text.Length)
                if ($length -lt $text.Length) {
                    $lineBreak = $text.LastIndexOf("`n", $length - 1)
                    if ($lineBreak -ge 0) { $length = $lineBreak + 1 }
                    elseif ([char]::IsHighSurrogate($text[$length - 1])) { $length-- }
                }
                $part++
                $longValues.Add([pscustomobject]@{
                        Sheet = $Sheet; Row = $rowNumber; Column = $column.Name; Part = $part; Text = $text.Substring(0, $length)
                    })
                $text = $text.Substring($length)
            }
        }
    }
}
function Set-SheetWidths {
    param(
        [Parameter(Mandatory)]$Worksheet,
        [Parameter(Mandatory)][int[]]$Widths
    )
    for ($i = 0; $i -lt $Widths.Length; $i++) {
        if (($i + 1) -le $Worksheet.Dimension.Columns) { $Worksheet.Column($i + 1).Width = $Widths[$i] }
    }
    Set-ExcelRange -Worksheet $Worksheet -Range $Worksheet.Dimension.Address -WrapText
}
function Hide-EmptyColumns {
    param([Parameter(Mandatory)]$Worksheet)
    if ($null -eq $Worksheet.Dimension) { return }
    for ($columnIndex = 1; $columnIndex -le $Worksheet.Dimension.Columns; $columnIndex++) {
        $hasData = $false
        for ($rowIndex = 2; $rowIndex -le $Worksheet.Dimension.Rows; $rowIndex++) {
            $value = $Worksheet.Cells[$rowIndex, $columnIndex].Value
            if ($null -ne $value -and -not ($value -is [string] -and [string]::IsNullOrWhiteSpace($value))) {
                $hasData = $true
                break
            }
        }
        if (-not $hasData) { $Worksheet.Column($columnIndex).Hidden = $true }
    }
}
$IssueWidths = @(20, 30, 20, 30, 10, 10, 10, 20, 50, 50, 40, 60, 14, 50, 30, 50, 40, 16)
$NoMfaWidths = @(20, 30, 20, 30, 10, 10, 10, 20, 50, 50, 40, 60, 14, 50, 30, 50)
$Tier0Widths = @(35, 20, 14, 14, 70, 70)
$PimGroupWidths = @(45, 38, 12, 12, 14, 14, 14, 45, 45, 45, 45, 40, 40, 40, 70, 45, 45)
$AzureGroupWidths = @(45, 38, 12, 12, 14, 14, 14, 45, 45, 45, 45, 40, 40, 40, 70, 40, 40, 14, 60, 50, 50, 50)
$AzurePolicyWidths = @(60, 30, 14, 12, 12, 12, 20, 20, 90, 70)
$WorkloadWidths = @(40, 38, 38, 16, 22, 60, 60, 45, 18, 40, 14, 14, 12, 40, 40, 70)
$FindingWidths = @(32, 10, 16, 45, 90, 60, 40)
function Get-UserReportLabel {
    param([Parameter(Mandatory)][string]$UserId)
    if ($script:userEnrichmentCache.ContainsKey($UserId)) {
        $r = $script:userEnrichmentCache[$UserId]
        $v = Coalesce (Get-PropertyValue $r 'UPN') (Get-PropertyValue $r 'DisplayName')
        if ($v) { return $v }
    }
    $UserId
}
function Add-OtherGroupLabels {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Groups,
        [Parameter(Mandatory)]$Labels,
        [Parameter(Mandatory)]$ExcludeGroupIds
    )
    foreach ($g in @($Groups)) {
        if (-not $g) { continue }
        $gid = [string]$g['id']
        if (-not $gid -or $ExcludeGroupIds.Contains($gid)) { continue }
        $gname = if ($g['displayName']) { $g.displayName } else { $gid }
            $isDyn = $g['groupTypes'] -contains 'DynamicMembership'
        $label = "$gname ($(if ($isDyn){'Dynamic'}else{'Static'}))"
        $null = $Labels.Add($label)
    }
}
function Build-UpnByRoleMap {
    param([Parameter(Mandatory)][hashtable]$AssignmentMap)
    $result = @{}
    foreach ($uid in $AssignmentMap.Keys) {
        foreach ($e in $AssignmentMap[$uid]) {
            if (-not $result.ContainsKey($e.RoleName)) { $result[$e.RoleName] = @{} }
            $upn = if ($p = Get-PropertyValue $e.Assignment 'Principal') { Get-UPNFromPrincipal $p } else { $null }
            if ($upn) { $result[$e.RoleName][$uid] = $upn }
        }
    }
    $result
}
function Add-DirectUserAssignments {
    param(
        [object[]]$Assignments,
        [hashtable]$Target,
        [switch]$RequireAssignedType
    )
    foreach ($a in $Assignments) {
        if ((Get-PrincipalType $a) -ne 'user') { continue }
        if ($RequireAssignedType) {
            $aT = Get-PropertyValue $a 'AssignmentType'
            if (-not $aT -or ([string]$aT).Trim() -ine 'Assigned') { continue }
        }
        $uid = Get-PrincipalId $a
        if (-not $uid) { continue }
        $rn = Coalesce (Get-RoleNameFromAssignment $a) '(unknown role)'
        if (-not $Target.ContainsKey($uid)) { $Target[$uid] = [System.Collections.Generic.List[object]]::new() }
        $null = $Target[$uid].Add([PSCustomObject]@{ RoleName = $rn; Assignment = $a })
        Add-UniqueMapValue -Map $script:userRoleMap -Key $uid -Value $rn
        if (-not $script:userMembershipMap.ContainsKey($uid)) {
            $script:userMembershipMap[$uid] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        }
    }
}
# --- Conditional Access documentation helpers (adapted from Nicola Suter; strict-mode safe via Get-Path) ---
function Get-Named {
    param(
        $Map,
        $Id
    )
    $k = [string]$Id
    if ($k -and $Map.ContainsKey($k)) { [string]$Map[$k] } else { $k }
}
function Resolve-CaId {
    param($Id)
    $k = [string]$Id
    if (-not $k) { return $k }
    if (-not [guid]::TryParse($k, $([ref][guid]::Empty))) { return $k }
    if ($script:caCache.ContainsKey($k)) { return $script:caCache[$k] }
    $n = $k
    if ($bulkUserLookup.ContainsKey($k)) {
        $n = [string](Coalesce (Get-PropertyValue $bulkUserLookup[$k] 'displayName') $k)
    } elseif ($script:groupDetailCache.ContainsKey($k)) {
        $n = $script:groupDetailCache[$k].Name
    } else {
        try {
            $o = Invoke-MgGraphRequest -Method GET -Uri ('https://graph.microsoft.com/beta/directoryObjects/{0}?$select=displayName' -f $k)
            $dn = [string](Get-PropertyValue $o 'displayName')
            if ($dn) { $n = $dn }
        } catch {
            Write-Verbose "Directory object $k not resolvable: $($_.Exception.Message)"
        }
    }
    $script:caCache[$k] = $n
    $n
}
function Remove-EmptyColumns {
    param([object[]]$Rows)
    $Rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $Rows.Count) { return @() }
    $keep = [System.Collections.Generic.List[string]]::new()
    foreach ($p in $Rows[0].PSObject.Properties.Name) {
        if (@($Rows | Where-Object {
                    -not [string]::IsNullOrWhiteSpace([string]$_.$p)
                }).Count) { $null = $keep.Add($p) }
    }
    @($Rows | Select-Object -Property $keep.ToArray())
}
function Build-ConditionalAccessRows {
    $sep = "`r`n"
    $locMap = @{}
    try {
        $locations = if ($ExportConditionalAccess) {
            $script:exportLocations = Invoke-WithRetry -Description 'CA named locations' -Operation {
                Get-MgBetaIdentityConditionalAccessNamedLocation -All -ErrorAction Stop
            }
            $script:exportLocations
        } else {
            Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/identity/conditionalAccess/namedLocations?$top=999' -Activity 'CA named locations'
        }
        foreach ($l in $locations) {
            $id = [string](Get-PropertyValue $l 'id')
            if ($id) { $locMap[$id] = [string](Coalesce (Get-PropertyValue $l 'displayName') $id) }
        }
    } catch {
        $script:locationsFailed = $true
        Write-CollectionFailure "CA named locations failed: $($_.Exception.Message)"
    }
    $roleMap = @{}
    try {
        foreach ($t in (Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/directoryRoleTemplates' -Activity 'CA role templates')) {
            $id = [string](Get-PropertyValue $t 'id')
            if ($id) { $roleMap[$id] = [string](Coalesce (Get-PropertyValue $t 'displayName') $id) }
        }
    } catch {
        Write-CollectionFailure "CA role templates failed: $($_.Exception.Message)"
    }
    $netMap = @{}
    try {
        foreach ($n in (Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/networkAccess/filteringProfiles' -Activity 'CA GSA profiles')) {
            $id = [string](Get-PropertyValue $n 'id')
            if ($id) { $netMap[$id] = [string](Coalesce (Get-PropertyValue $n 'name') $id) }
        }
    } catch {
        Write-Verbose "GSA filtering profiles unavailable: $($_.Exception.Message)"
    }
    $policies = $caPolicies
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $policies) {
        try {
            $cu = Get-Path $p 'conditions.users'
            $capp = Get-Path $p 'conditions.applications'
            $cloc = Get-Path $p 'conditions.locations'
            $cdev = Get-Path $p 'conditions.devices'
            $ccli = Get-Path $p 'conditions.clientApplications'
            $gc = Get-Path $p 'grantControls'
            $sc = Get-Path $p 'sessionControls'
            $egu = Get-PropertyValue $cu 'excludeGuestsOrExternalUsers'
            $as = Get-PropertyValue $gc 'authenticationStrength'
            $gsa = Get-PropertyValue $sc 'globalSecureAccessFilteringProfile'
            $grant = @(Get-PropertyValue $gc 'builtInControls')
            if (Get-PropertyValue $gc 'termsOfUse') { $grant += 'termsOfUse' }
            if (Get-PropertyValue $as 'displayName') { $grant += 'authenticationStrength' }
            $sif = if (Get-PropertyValue $sc 'signInFrequency') {
                if ((Get-Path $sc 'signInFrequency.frequencyInterval') -eq 'timeBased') {
                    "$(Get-Path $sc 'signInFrequency.value') $(Get-Path $sc 'signInFrequency.type')"
                } else {
                    Get-Path $sc 'signInFrequency.frequencyInterval'
                }
            } else { $null }
            $webFilter = if ($gsa) {
                $pid2 = [string](Get-PropertyValue $gsa 'profileId')
                if ($pid2 -and $netMap.ContainsKey($pid2)) { $netMap[$pid2] } else { $null }
            } else { $null }
            $rows.Add([PSCustomObject]@{
                    Name                                      = Get-PropertyValue $p 'displayName'
                    State                                     = Get-PropertyValue $p 'state'
                    IncludeUsers                              = (@(Get-PropertyValue $cu 'includeUsers')  | ForEach-Object { Resolve-CaId $_ }) -join $sep
                    IncludeGroups                             = (@(Get-PropertyValue $cu 'includeGroups') | ForEach-Object { Resolve-CaId $_ }) -join $sep
                    IncludeRoles                              = (@(Get-PropertyValue $cu 'includeRoles')  | ForEach-Object { Get-Named $roleMap $_ }) -join $sep
                    ExcludeUsers                              = (@(Get-PropertyValue $cu 'excludeUsers')  | ForEach-Object { Resolve-CaId $_ }) -join $sep
                    ExcludeGuestOrExternalUserTypes           = Get-PropertyValue $egu 'guestOrExternalUserTypes'
                    ExcludeGuestOrExternalUserTenants         = (@(Get-Path $egu 'externalTenants.members')) -join $sep
                    ExcludeGroups                             = (@(Get-PropertyValue $cu 'excludeGroups') | ForEach-Object { Resolve-CaId $_ }) -join $sep
                    ExcludeRoles                              = (@(Get-PropertyValue $cu 'excludeRoles')  | ForEach-Object { Get-Named $roleMap $_ }) -join $sep
                    IncludeApps                               = (@(Get-PropertyValue $capp 'includeApplications') | ForEach-Object { Get-Named $spNamesByAppId $_ }) -join $sep
                    ExcludeApps                               = (@(Get-PropertyValue $capp 'excludeApplications') | ForEach-Object { Get-Named $spNamesByAppId $_ }) -join $sep
                    ApplicationFilterMode                     = Get-Path $capp 'applicationFilter.mode'
                    ApplicationFilterRule                     = Get-Path $capp 'applicationFilter.rule'
                    IncludeAuthenticationContext              = (@(Get-PropertyValue $capp 'includeAuthenticationContextClassReferences') | ForEach-Object {
                            if ($authContextMap.ContainsKey([string]$_)) { $authContextMap[[string]$_] } else { $_ }
                        }) -join $sep
                    IncludeUserActions                        = (@(Get-PropertyValue $capp 'includeUserActions')) -join $sep
                    ClientAppTypes                            = (@(Get-Path $p 'conditions.clientAppTypes')) -join $sep
                    IncludePlatforms                          = (@(Get-Path $p 'conditions.platforms.includePlatforms')) -join $sep
                    ExcludePlatforms                          = (@(Get-Path $p 'conditions.platforms.excludePlatforms')) -join $sep
                    IncludeLocations                          = (@(Get-PropertyValue $cloc 'includeLocations') | ForEach-Object { Get-Named $locMap $_ }) -join $sep
                    ExcludeLocations                          = (@(Get-PropertyValue $cloc 'excludeLocations') | ForEach-Object { Get-Named $locMap $_ }) -join $sep
                    DeviceFilterMode                          = Get-Path $cdev 'deviceFilter.mode'
                    DeviceFilterRule                          = Get-Path $cdev 'deviceFilter.rule'
                    SignInRiskLevels                          = (@(Get-Path $p 'conditions.signInRiskLevels')) -join $sep
                    UserRiskLevels                            = (@(Get-Path $p 'conditions.userRiskLevels')) -join $sep
                    ServicePrincipalRiskLevels                = (@(Get-Path $p 'conditions.servicePrincipalRiskLevels')) -join $sep
                    IncludeServicePrincipals                  = (@(Get-PropertyValue $ccli 'includeServicePrincipals') | ForEach-Object { Get-Named $spNamesById $_ }) -join $sep
                    ExcludeServicePrincipals                  = (@(Get-PropertyValue $ccli 'excludeServicePrincipals') | ForEach-Object { Get-Named $spNamesById $_ }) -join $sep
                    ServicePrincipalFilterMode                = Get-Path $ccli 'servicePrincipalFilter.mode'
                    ServicePrincipalFilter                    = Get-Path $ccli 'servicePrincipalFilter.rule'
                    GrantControls                             = (@($grant | Sort-Object -Unique)) -join $sep
                    GrantControlsOperator                     = Get-PropertyValue $gc 'operator'
                    AuthenticationStrength                    = Get-PropertyValue $as 'displayName'
                    AuthenticationStrengthAllowedCombinations = (@(Get-PropertyValue $as 'allowedCombinations')) -join $sep
                    ApplicationEnforcedRestrictions           = Get-Path $sc 'applicationEnforcedRestrictions.isEnabled'
                    CloudAppSecurity                          = Get-Path $sc 'cloudAppSecurity.isEnabled'
                    DisableResilienceDefaults                 = Get-PropertyValue $sc 'disableResilienceDefaults'
                    PersistentBrowser                         = Get-Path $sc 'persistentBrowser.mode'
                    SignInFrequency                           = $sif
                    RequireTokenProtection                    = Get-Path $sc 'secureSignInSession.isEnabled'
                    GlobalSecureAccessFilteringProfile        = $webFilter
                    ContinuousAccessEvaluationMode            = Get-Path $sc 'continuousAccessEvaluation.mode'
                    PolicyGuid                                = Get-PropertyValue $p 'id'
                })
        } catch {
            Write-CollectionFailure "CA policy '$(Get-PropertyValue $p 'displayName')' failed: $($_.Exception.Message)"
        }
    }
    @($rows.ToArray())
}
# --- Tier 0 role-reduction sheet builder ---
# For each Tier 0 role, counts DISTINCT USERS on each path (direct active/eligible; group members; PIM-for-Groups eligible members)
# and lists them tagged. Col C = "Eligible users" (distinct count), Col D = "Active users" (distinct count).
function Build-Tier0RoleReductionRows {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()]$Roles,
        [Parameter(Mandatory)]$ActiveByRoleId,
        [Parameter(Mandatory)]$EligibleByRoleId,
        [Parameter(Mandatory)][AllowEmptyCollection()]$RoleReportRows
    )
    $reportByName = @{}
    foreach ($r in @($RoleReportRows)) {
        $n = Get-PropertyValue $r 'RoleName'
        if ($n) { $reportByName[[string]$n] = $r }
    }
    $getItems = {
        param(
            $map,
            $rid
        )
        if (($map -is [System.Collections.IDictionary]) -and $map.Contains($rid)) { @($map[$rid]) } else { @() }
    }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($role in (@($Roles) | Where-Object {
                $Tier0RoleArray -contains (Get-PropertyValue $_ 'DisplayName')
            } | Sort-Object DisplayName)) {
        $rn = [string](Get-PropertyValue $role 'DisplayName')
        $rid = [string](Get-PropertyValue $role 'Id')
        $activeIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $eligibleIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $userPkgs = @{}  # uid to HashSet of access-package names on the group-based path
        $register = {
            param($uid, [bool]$isActive, $gid)
            if (-not $uid) { return }
            if ($isActive) { $null = $activeIds.Add($uid) } else { $null = $eligibleIds.Add($uid) }
            if (-not $userPkgs.ContainsKey($uid)) {
                $userPkgs[$uid] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            if ($gid -and $script:groupAccessPackageMap.ContainsKey($gid) -and $script:userAccessPackageMap.ContainsKey($uid)) {
                foreach ($pk in @($script:groupAccessPackageMap[$gid] | Where-Object {
                            $script:userAccessPackageMap[$uid].Contains($_)
                        })) { $null = $userPkgs[$uid].Add($packageNames[$pk]) }
            }
        }
        foreach ($a in (& $getItems $ActiveByRoleId $rid)) {
            if (-not $a) { continue }
            switch (Get-PrincipalType $a) {
                'user' { & $register (Get-PrincipalId $a) $true $null }
                'group' {
                    $gid = Get-PrincipalId $a
                    if (-not $gid) { break }
                    foreach ($uid in @(if ($script:groupMemberUserMap.ContainsKey($gid)) { $script:groupMemberUserMap[$gid] } else { @() })) { & $register $uid $true $gid }
                    foreach ($uid in @(if ($script:groupPimEligibleMemberMap.ContainsKey($gid)) {
                                $script:groupPimEligibleMemberMap[$gid]
                            } else { @() })) { & $register $uid $false $gid }
                }
            }
        }
        foreach ($a in (& $getItems $EligibleByRoleId $rid)) {
            if (-not $a) { continue }
            switch (Get-PrincipalType $a) {
                'user' { & $register (Get-PrincipalId $a) $false $null }
                'group' {
                    $gid = Get-PrincipalId $a
                    if (-not $gid) { break }
                    foreach ($uid in @(if ($script:groupMemberUserMap.ContainsKey($gid)) { $script:groupMemberUserMap[$gid] } else { @() })) { & $register $uid $false $gid }
                    foreach ($uid in @(if ($script:groupPimEligibleMemberMap.ContainsKey($gid)) {
                                $script:groupPimEligibleMemberMap[$gid]
                            } else { @() })) { & $register $uid $false $gid }
                }
            }
        }
        $pkgMap = [System.Collections.Generic.SortedDictionary[string, System.Collections.Generic.List[string]]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $nonPkg = [System.Collections.Generic.List[string]]::new()
        foreach ($uid in $userPkgs.Keys) {
            $label = Get-UserReportLabel -UserId $uid
            $paths = @()
            if ($activeIds.Contains($uid)) { $paths += 'active' }
            if ($eligibleIds.Contains($uid)) { $paths += 'eligible' }
            $isInactive = $true
            if ($script:userEnrichmentCache.ContainsKey($uid)) {
                $ls = Get-PropertyValue $script:userEnrichmentCache[$uid] 'LastSignIn'
                if (Test-RecentSignIn -LastSignIn ([string]$ls)) { $isInactive = $false }
            }
            if ($isInactive) { $paths += 'inactive' }
            $disp = "$label ($($paths -join ', '))"
            $matchedPkgs = @($userPkgs[$uid])
            if ($matchedPkgs.Count -gt 0) {
                foreach ($pk in $matchedPkgs) {
                    if (-not $pkgMap.ContainsKey($pk)) {
                        $pkgMap[$pk] = [System.Collections.Generic.List[string]]::new()
                    }
                    if (-not $pkgMap[$pk].Contains($disp)) { $null = $pkgMap[$pk].Add($disp) }
                }
            } elseif (-not $nonPkg.Contains($disp)) { $null = $nonPkg.Add($disp) }
        }
        $pkgLines = [System.Collections.Generic.List[string]]::new()
        $first = $true
        foreach ($pk in $pkgMap.Keys) {
            if (-not $first) { $null = $pkgLines.Add('') }
            $first = $false
            $null = $pkgLines.Add("${pk}:")
            $null = $pkgLines.Add(($pkgMap[$pk] | Sort-Object) -join ', ')
        }
        $maxAct = if ($reportByName.ContainsKey($rn)) {
            [string](Get-PropertyValue $reportByName[$rn] 'MaxActivation')
        } else { 'Not Configured' }
        $null = $rows.Add([PSCustomObject]@{
                'Role name'                             = $rn
                'Max activation time'                   = $maxAct
                'Eligible users'                        = $eligibleIds.Count
                'Active users'                          = $activeIds.Count
                'Users assigned via access package'     = ($pkgLines -join "`n")
                'Users assigned not via access package' = (($nonPkg | Sort-Object) -join "`n")
            })
    }
    if (-not $rows.Count) {
        return @([PSCustomObject]@{ Notice = 'No Tier 0 roles found in the PIM role configuration data.' })
    }
    @($rows.ToArray())
}
# Distinct users holding a role by any path; eligible assignments and PIM-for-Groups eligible members count as eligible.
function Get-RoleHolderIds {
    param(
        [Parameter(Mandatory)][string]$RoleId,
        [Parameter(Mandatory)]$ActiveByRoleId,
        [Parameter(Mandatory)]$EligibleByRoleId
    )
    $active = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $eligible = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($pair in @(@{ Map = $ActiveByRoleId; Target = $active }, @{ Map = $EligibleByRoleId; Target = $eligible })) {
        if (-not $pair.Map.ContainsKey($RoleId)) { continue }
        foreach ($a in @($pair.Map[$RoleId])) {
            $principalId = [string](Get-PrincipalId $a)
            if (-not $principalId) { continue }
            switch (Get-PrincipalType $a) {
                'user' { $null = $pair.Target.Add($principalId) }
                'group' {
                    foreach ($uid in @(if ($script:groupMemberUserMap.ContainsKey($principalId)) { $script:groupMemberUserMap[$principalId] })) {
                        $null = $pair.Target.Add([string]$uid)
                    }
                    foreach ($uid in @(if ($script:groupPimEligibleMemberMap.ContainsKey($principalId)) { $script:groupPimEligibleMemberMap[$principalId] })) {
                        $null = $eligible.Add([string]$uid)
                    }
                }
            }
        }
    }
    [PSCustomObject]@{ Active = $active; Eligible = $eligible }
}
# --- Mutable run-state (hashtables/sets populated as phases run) ---
$script:roleAssignmentGroupMap, $script:userMembershipMap, $script:groupMemberUserMap = @{}, @{}, @{}
$script:userOtherGroupsMap, $script:groupAccessPackageMap, $script:userAccessPackageMap = @{}, @{}, @{}
$script:directActiveAssignments, $script:directEligibleAssignments, $script:userEnrichmentCache = @{}, @{}, @{}
$script:userRoleMap, $script:roleNameById = @{}, @{}
$groupProperties = 'id,displayName,groupTypes,membershipRule,isAssignableToRole'
$groupPimPath = '/identityGovernance/privilegedAccess/group'
$script:groupEligibleOwners = @{}
$script:standingGroupUsers = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
# Group-to-role split (group sheets), PIM-for-Groups eligible members, CA exclusion map, CA display-name cache
$script:groupActiveRoleMap, $script:groupEligibleRoleMap = @{}, @{}
$script:groupPimEligibleMemberMap, $script:groupPimEligibleGroupMap = @{}, @{}
$script:userCaExclusionMap, $script:caCache = @{}, @{}
# Caches shared by the Entra Groups and Azure Groups sheets (both ask about the same groups)
$script:groupMemberUpnCache, $script:pimGroupPolicyCache, $script:pimGroupEnabledCache, $script:groupIsDynamicCache = @{}, @{}, @{}, @{}
$script:groupMemberFailureCache = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:prefixDiscoveredGroups = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:membershipLabelGroupId = @{}
$script:ServiceAccountPrefix = $ServiceAccountPrefix
$script:InactiveDaysThreshold = $InactiveDaysThreshold
$script:NonRetryableErrorPattern = $NonRetryableErrorPattern
$script:noMfaUserIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$bulkUserLookup, $skuNameMap = @{}, @{}
$totalRolesReturned, $totalPrefixGroupsAdded = 0, 0
$groupFailures = [System.Collections.Generic.List[string]]::new()
$azureRoleNameById, $azureGroupAccessMap, $azureUserAccessMap = @{}, @{}, @{}
$azureSpAccessMap = @{}
$script:groupSpMemberMap = @{}
$azureSweepError = ''
$azScopes = @()
$script:userAzureAccessMap, $script:userAzureIssueMap, $script:groupDetailCache = @{}, @{}, @{}
$script:groupOwnerCache = @{}
$script:groupNestedCache = @{}
$script:azurePrivilegedUserIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
# Not $findings: the role and Azure-group loops run at script scope and use a local $findings list.
$script:findingRows = [System.Collections.Generic.List[object]]::new()
$script:findingKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
# === Phase 0: bulk user inventory + SKU lookup ===
Start-AuditPhase '0 - Bulk user inventory'
Write-Host "`nPhase 0 - Bulk user fetch + SKU name resolution" -ForegroundColor Cyan
$upnToUserId = @{}
$bulkUsers = Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/users?$select=id,displayName,userPrincipalName,userType,companyName,accountEnabled,onPremisesSyncEnabled,signInActivity,assignedLicenses,assignedPlans&$top=999' -Activity 'Bulk user inventory'
foreach ($u in $bulkUsers) {
    $id = [string]$u['id']
    if ($id) {
        $bulkUserLookup[$id] = $u
        if ($u['userPrincipalName']) { $upnToUserId[$u.userPrincipalName] = $id }
    }
}
$bulkUsers = $null
Write-Host "Bulk users loaded: $($bulkUserLookup.Count)" -ForegroundColor Green
$script:breakGlassIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$breakGlassIdByUpn, $breakGlassStatus = @{}, [ordered]@{}
foreach ($bg in $BreakGlassUpn) {
    $bgUser = if ($upnToUserId.ContainsKey($bg)) { $bulkUserLookup[$upnToUserId[$bg]] }
    if (-not $bgUser) {
        $breakGlassStatus[$bg] = 'not found'
        Add-Finding -CheckId 'ADMIN-BREAKGLASS-MISSING' -Severity 'Medium' -Area 'Break-glass accounts' -Object $bg -Detail 'Break-glass account was not found in the tenant.' -Remediation 'Correct the -BreakGlassUpn value, or create the emergency-access account.'
        continue
    }
    $bgId = [string](Get-PropertyValue $bgUser 'id')
    $null = $script:breakGlassIds.Add($bgId)
    $breakGlassIdByUpn[$bg] = $bgId
    if ((Get-PropertyValue $bgUser 'accountEnabled') -eq $false) {
        $breakGlassStatus[$bg] = 'disabled'
        Add-Finding -CheckId 'ADMIN-BREAKGLASS-MISSING' -Severity 'Medium' -Area 'Break-glass accounts' -Object $bg -Detail 'Break-glass account is disabled, so it cannot be used in an emergency.' -Remediation 'Enable the emergency-access account and test its sign-in.'
    } else {
        $breakGlassStatus[$bg] = 'enabled'
    }
}
if ($BreakGlassUpn.Count) {
    $breakGlassUsable = @($breakGlassStatus.Values | Where-Object { $_ -eq 'enabled' }).Count
    if ($breakGlassUsable -lt 2) {
        Add-Finding -CheckId 'ADMIN-BREAKGLASS-COUNT' -Severity 'Medium' -Area 'Break-glass accounts' -Object 'Break-glass accounts' -Detail "$breakGlassUsable of the 2 emergency-access accounts that CIS 1.1.2 expects exist and are enabled (-BreakGlassUpn: $($BreakGlassUpn -join ', '))." -Remediation 'Keep two cloud-only, unlicensed emergency-access accounts with Global Administrator, and pass both in -BreakGlassUpn.'
    }
}
$subscribedSkus = if ($ExportConditionalAccess) {
    Invoke-WithRetry -Description 'Subscribed SKUs' -Operation { Get-MgSubscribedSku -All -ErrorAction Stop }
} else {
    Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus?$select=skuId,skuPartNumber,servicePlans' -Activity 'Subscribed SKUs'
}
foreach ($s in $subscribedSkus) {
    $sid = [string](Get-PropertyValue $s 'skuId')
    $sn = [string](Get-PropertyValue $s 'skuPartNumber')
    if ($sid -and $sn) { $skuNameMap[$sid] = $sn }
}
Write-Host "Tenant SKUs loaded: $($skuNameMap.Count)" -ForegroundColor Green
# === Phase 0B: users without MFA registration (No-MFA sheet seed) ===
Start-AuditPhase '0B - Authentication registration'
Write-Host "`nPhase 0B - Querying users without MFA enabled" -ForegroundColor Cyan
$registrationMethods = @{}
$registrationError = ''
try {
    $registration = Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails' -Activity 'Authentication registration'
    foreach ($n in $registration) {
        $id = [string]$n['id']
        if (-not $id) { continue }
        if ($n['userType'] -eq 'Member' -and $n['isMfaCapable'] -eq $false) { $null = $script:noMfaUserIds.Add($id) }
        if ($null -ne $n['methodsRegistered']) { $registrationMethods[$id] = @($n.methodsRegistered) }
    }
    $registration = $null
    Write-Host "Users without MFA (Member): $($script:noMfaUserIds.Count)" -ForegroundColor Green
} catch {
    $registrationError = $_.Exception.Message
    Write-CollectionFailure "Authentication registration incomplete: $registrationError"
}
# === Phase 0C: Conditional Access auth-context class references ===
Write-Host "`nPhase 0C - Loading authentication context class references" -ForegroundColor Cyan
$authContextMap = @{}
try {
    $resp = Invoke-WithRetry -Description 'Authentication contexts' -Operation {
        Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/authenticationContextClassReferences'
    }
    foreach ($a in @((Get-PropertyValue $resp 'value'))) {
        $id = [string](Get-PropertyValue $a 'id')
        $nm = [string](Get-PropertyValue $a 'displayName')
        if ($id -and $nm) { $authContextMap[$id] = $nm }
    }
    Write-Host "Auth context references loaded: $($authContextMap.Count)" -ForegroundColor Green
} catch {
    Write-CollectionFailure "Auth context lookup failed: $($_.Exception.Message)"
}
# === Phase 1: role defs + policies + active/eligible PIM assignments ===
Start-AuditPhase '1 - Role configuration'
Write-Host "`nPhase 1 - PIM role configuration + BP1" -ForegroundColor Cyan
$roles = @(Invoke-WithRetry -Description 'Role definitions'             -Operation {
        Get-MgRoleManagementDirectoryRoleDefinition -All -ErrorAction Stop
    })
$totalRolesReturned = $roles.Count
$roleTemplateIdByName = @{}
foreach ($r in $roles) {
    if ($r.Id) { $script:roleNameById[[string]$r.Id] = [string]$r.DisplayName }
    if ($r.DisplayName) { $roleTemplateIdByName[[string]$r.DisplayName] = [string](Coalesce (Get-PropertyValue $r 'TemplateId') $r.Id) }
}
# isPrivileged is beta-only; CIS 5.3.1 and ZTA scope their privileged-role checks with it.
$rolePrivilegedById = @{}
try {
    foreach ($d in @(Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/roleManagement/directory/roleDefinitions?$select=id,isPrivileged' -Activity 'Role privileged flags' -Quiet)) {
        $rid = [string](Get-PropertyValue $d 'id')
        $flag = Get-PropertyValue $d 'isPrivileged'
        if ($rid -and $null -ne $flag) { $rolePrivilegedById[$rid] = [bool]$flag }
    }
} catch {
    Write-CollectionFailure "Role privileged-flag lookup failed: $($_.Exception.Message)"
}
$policies = @(Invoke-WithRetry -Description 'Policy assignments'           -Operation {
        Get-MgPolicyRoleManagementPolicyAssignment -Filter "scopeId eq '/' and scopeType eq 'DirectoryRole'" -ExpandProperty "policy(`$expand=rules)" -All -ErrorAction Stop
    })
$active = @(Invoke-WithRetry -Description 'Active assignment schedules'  -Operation {
        Get-MgRoleManagementDirectoryRoleAssignmentSchedule -All -ExpandProperty principal -ErrorAction Stop
    })
$eligible = @(Invoke-WithRetry -Description 'Eligible assignments'         -Operation {
        Get-MgRoleManagementDirectoryRoleEligibilitySchedule -All -ExpandProperty principal -ErrorAction Stop
    })
# List-backed buckets (avoid O(n^2) '+=' array rebuilds inside the loop)
$activeByRole, $eligibleByRole, $policyByRole = @{}, @{}, @{}
foreach ($a in $active) {
    $rid = Get-RoleId $a
    if ($rid) {
        if (-not $activeByRole.ContainsKey($rid)) {
            $activeByRole[$rid] = [System.Collections.Generic.List[object]]::new()
        }
        $null = $activeByRole[$rid].Add($a)
    }
}
foreach ($a in $eligible) {
    $rid = Get-RoleId $a
    if ($rid) {
        if (-not $eligibleByRole.ContainsKey($rid)) {
            $eligibleByRole[$rid] = [System.Collections.Generic.List[object]]::new()
        }
        $null = $eligibleByRole[$rid].Add($a)
    }
}
foreach ($p in $policies) {
    if ($rid = Get-RoleId $p) { $policyByRole[$rid] = $p }
}
# === Phase 1B: direct (non-group) user PIM assignments ===
Write-Host "`nPhase 1B - Collect direct user PIM assignments" -ForegroundColor Cyan
Add-DirectUserAssignments -Assignments $active   -Target $script:directActiveAssignments   -RequireAssignedType
Add-DirectUserAssignments -Assignments $eligible -Target $script:directEligibleAssignments
Write-Host "Direct active subjects: $($script:directActiveAssignments.Count); eligible: $($script:directEligibleAssignments.Count)" -ForegroundColor Green
$eligibleUpnByRole = Build-UpnByRoleMap -AssignmentMap $script:directEligibleAssignments
$roleGroupIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($assignment in @($active) + @($eligible)) {
    if ((Get-PrincipalType $assignment) -eq 'group') {
        $id = Get-PrincipalId $assignment
        if ($id) { $null = $roleGroupIds.Add($id) }
    }
}
Read-GroupPim -GroupIds @($roleGroupIds)
# --- Report/issue column headers (LastSignIn header derives from InactiveDaysThreshold) ---
$ColOnPremSync = 'onprem sync enabled - (PIM accounts should be cloud native)'
$ColAccountEnabled = 'Account Enabled - (disabled accounts should be offboarded)'
$ColLastSignIn = "LastSignInDateTime - (accounts not used in $InactiveDaysThreshold days should be removed from PIM)"
$ColCompany = 'Company'
$ColManagerEmail = 'Manager Email'
$ColLicenseAssigned = 'Licenses Assigned - (privileged accounts need Entra P2 and no mailbox service plan)'
$ColGroups = 'Role-granting groups'
$ColPrefixGroups = 'Prefix groups (no role) - (found by -NamingPrefix; hold no Entra or Azure role)'
$ColOtherGroups = 'Other Groups - (group memberships not listed in the two group columns)'
$ColAzureRoles = 'Azure roles - (role @ scope [assignment path])'
$ColAzureTier = 'Azure Tier - (Tier 0 = Owner, User Access Administrator or RBAC Administrator at root, management group or subscription)'
$ColDirectAssign = 'issues'
$ColGroupIssues = 'issues'
$ColHighestTier = 'Highest Role Tier - (Tier0 is highest risk)'
$ColExcludedCa = 'excluded CA policies'
$ColMethods = 'Methods registered'
$ColPhishingResistant = 'Phishing-resistant MFA - (passkey, FIDO2 security key or Windows Hello for Business registered)'
$ColAuthContext = 'Authentication Context - (auth context configured for the role, if any)'
$ColApprovalRequired = 'Requires Approval - (Approval_EndUser_Assignment isApprovalRequired)'
$ColApprovers = 'Approvers - (primary approvers when approval is required)'
$ColMsPrivileged = 'Microsoft privileged - (isPrivileged on the role definition)'
$report = foreach ($role in $roles) {
    $activeItems = @($activeByRole[$role.Id])
    $eligibleItems = @($eligibleByRole[$role.Id])
    $policy = $policyByRole[$role.Id]
    $maxActivation, $authContextName, $approvalRequired = 'Not Configured', '', 'Unknown'
    $approvers = [System.Collections.Generic.List[string]]::new()
    if ($policy) {
        $rules = Get-NestedProp $policy 'Policy' 'Rules'
        if ($rules) {
            if ($rule = $rules | Where-Object {
                    $_.Id -eq 'Expiration_EndUser_Assignment'
                } | Select-Object -First 1) {
                $md = Get-NestedProp $rule 'AdditionalProperties' 'maximumDuration'
                if ($md) { $maxActivation = [string]$md }
            }
            if ($auth = $rules | Where-Object {
                    $_.Id -eq 'AuthenticationContext_EndUser_Assignment'
                } | Select-Object -First 1) {
                $ap = Get-PropertyValue $auth 'AdditionalProperties'
                if ((Get-PropertyValue $ap 'isEnabled') -eq $true) {
                    $cv = [string](Get-PropertyValue $ap 'claimValue')
                    if ($cv) {
                        $authContextName = if ($authContextMap.ContainsKey($cv)) { $authContextMap[$cv] } else { $cv }
                    }
                }
            }
            if ($apr = $rules | Where-Object {
                    $_.Id -eq 'Approval_EndUser_Assignment'
                } | Select-Object -First 1) {
                $req = Get-NestedProp (Get-PropertyValue $apr 'AdditionalProperties') 'setting' 'isApprovalRequired'
                if ($null -ne $req) {
                    $approvalRequired = if ($req -eq $true) { 'Yes' } else { 'No' }
                }
                foreach ($stage in @(Get-Path (Get-PropertyValue $apr 'AdditionalProperties') 'setting.approvalStages')) {
                    foreach ($approver in @(Get-PropertyValue $stage 'primaryApprovers')) {
                        if ($approver) { $null = $approvers.Add((Get-ApproverLabel $approver)) }
                    }
                }
            }
        }
    }
    $bp1 = [System.Collections.Generic.List[string]]::new()
    foreach ($pair in @(@{
                Items    = $activeItems
                IsActive = $true
            }, @{
                Items    = $eligibleItems
                IsActive = $false
            })) {
        foreach ($a in $pair.Items) {
            if (-not $a -or (Get-PrincipalType $a) -ne 'group') { continue }
            $gid = Get-PrincipalId $a
            if (-not $gid) { continue }
            $gname = Coalesce (Get-DisplayName (Get-PropertyValue $a 'Principal')) $gid
            Add-RoleAssignmentGroup -GroupId $gid -GroupName $gname -RoleName $role.DisplayName
            if ($pair.IsActive) {
                Add-UniqueMapValue -Map $script:groupActiveRoleMap -Key $gid -Value $role.DisplayName
            } else {
                Add-UniqueMapValue -Map $script:groupEligibleRoleMap -Key $gid -Value $role.DisplayName
            }
            if ($pair.IsActive -and $script:pimGroupEnabledCache[$gid] -eq $false) {
                $window = Get-EntraAssignmentWindow $a
                $msg = "group:$gname has an ACTIVE ($window) assignment to this PIM role but PIM for Groups is not enabled on it (use pim for groups)."
                $null = $bp1.Add($msg)
                Add-Finding -CheckId 'ENTRA-GROUP-ACTIVE-NO-PIMGROUPS' -Severity (Get-SeverityForWindow $window $role.DisplayName) -Area 'Entra roles' -Object $gname -Detail "$($role.DisplayName): $msg" -Remediation 'Make the group role assignment eligible, or enable PIM for Groups and make members eligible.'
            }
        }
    }
    $findings = [System.Collections.Generic.List[string]]::new()
    foreach ($f in $bp1) { $null = $findings.Add($f) }
    foreach ($a in @($activeItems | Where-Object {
                $_ -and (Get-PrincipalType $_) -eq 'user' -and ([string](Get-PropertyValue $_ 'AssignmentType')).Trim() -ieq 'Assigned'
            })) {
        $upn = Get-UPNFromPrincipal (Get-PropertyValue $a 'Principal')
        if (-not $upn -or -not (Test-ShouldIncludeBp2Finding -RoleName $role.DisplayName -UserPrincipalName $upn -UserId ([string](Get-PrincipalId $a)))) { continue }
        $window = Get-EntraAssignmentWindow $a
        $msg = Get-DirectActiveMessage -Upn $upn -RoleName $role.DisplayName -Assignment $a
        $null = $findings.Add($msg)
        Add-Finding -CheckId 'ENTRA-USER-DIRECT-ACTIVE' -Severity (Get-SeverityForWindow $window $role.DisplayName) -Area 'Entra roles' -Object $upn -Detail $msg -Remediation 'Convert to an eligible assignment and activate through PIM when needed.'
    }
    $eligMap = if ($eligibleUpnByRole.ContainsKey($role.DisplayName)) { $eligibleUpnByRole[$role.DisplayName] } else { @{} }
    [PSCustomObject]@{
        RoleName             = $role.DisplayName
        RiskCategory         = Get-Risk $role.DisplayName
        ActiveAssignments    = ((Join-Names -Items $activeItems   -Mode Active) -replace "`n", "`n`n")
        EligibleAssignments  = ((Join-Names -Items $eligibleItems -Mode Eligible -DirectEligibleUpnMap $eligMap) -replace "`n", "`n`n")
        MaxActivation        = $maxActivation
        $ColAuthContext      = $authContextName
        $ColApprovalRequired = $approvalRequired
        $ColApprovers        = (($approvers | Sort-Object -Unique) -join "`n")
        $ColGroupIssues      = ($findings -join "`n`n")
    }
}
$rolePolicyByName, $rolePrivilegedByName = @{}, @{}
foreach ($role in $roles) {
    $rolePolicyByName[[string]$role.DisplayName] = $policyByRole[[string]$role.Id]
    $rolePrivilegedByName[[string]$role.DisplayName] = if ($rolePrivilegedById.ContainsKey([string]$role.Id)) {
        if ($rolePrivilegedById[[string]$role.Id]) { 'Yes' } else { 'No' }
    } else { 'Unknown' }
}
$report = foreach ($row in $report) {
    $summary = Get-RolePolicySummary -Policy $rolePolicyByName[[string]$row.RoleName]
    $null = $row |
        Add-Member -NotePropertyName 'MFA required on activation' -NotePropertyValue $summary.MfaRequired -PassThru
    $null = $row |
        Add-Member -NotePropertyName 'Justification required' -NotePropertyValue $summary.JustificationRequired -PassThru
    $null = $row |
        Add-Member -NotePropertyName 'Ticketing required' -NotePropertyValue $summary.TicketingRequired -PassThru
    $null = $row |
        Add-Member -NotePropertyName 'Permanent eligible assignments allowed' -NotePropertyValue $summary.PermanentEligibleAllowed -PassThru
    $null = $row |
        Add-Member -NotePropertyName 'Permanent active assignments allowed' -NotePropertyValue $summary.PermanentActiveAllowed -PassThru
    $null = $row |
        Add-Member -NotePropertyName 'PIM notifications' -NotePropertyValue $summary.Notifications -PassThru
    $msPrivileged = $rolePrivilegedByName[[string]$row.RoleName]
    $null = $row | Add-Member -NotePropertyName $ColMsPrivileged -NotePropertyValue $msPrivileged -PassThru
    if ($msPrivileged -eq 'Yes' -and $row.RiskCategory -eq 'Tier3') {
        Add-Finding -CheckId 'ROLE-TIER-UNCLASSIFIED' -Severity 'Info' -Area 'Role tiers' -Object ([string]$row.RoleName) -Detail 'Microsoft marks this role as privileged, but the report classes it as Tier 3, so direct active assignments to it are not reported.' -Remediation 'Add the role to $Tier0RoleArray, $Tier1RoleArray or $Tier2RoleArray in Invoke-PrivilegedAccessAudit.ps1.'
    }
    if ($row.RiskCategory -eq 'Tier0') {
        $policyIssues = @(@(Get-Tier0PolicyIssues $summary) + @(Get-Tier0ApprovalIssue -RoleName ([string]$row.RoleName) -ApprovalRequired $row.$ColApprovalRequired -Approvers $row.$ColApprovers) + @(Get-Tier0NotificationIssue $rolePolicyByName[[string]$row.RoleName]))
        if ($policyIssues.Count) {
            $null = $row |
                Add-Member -NotePropertyName 'Tier 0 policy issues' -NotePropertyValue (($policyIssues.Detail) -join "`n`n") -PassThru
            foreach ($issue in $policyIssues) {
                Add-Finding -CheckId $issue.CheckId -Severity $issue.Severity -Area 'Tier 0 role policy' -Object ([string]$row.RoleName) -Detail $issue.Detail -Remediation $issue.Remediation
            }
        } else {
            $null = $row | Add-Member -NotePropertyName 'Tier 0 policy issues' -NotePropertyValue '' -PassThru
        }
    }
    $row
}
$groupTargets = @($script:roleAssignmentGroupMap.Values | Sort-Object GroupName, GroupId)
Write-Host "Roles: $totalRolesReturned; role-assigned groups: $($groupTargets.Count)" -ForegroundColor Green
# === Phase 1C: expand discovery to groups matching -NamingPrefix (these also land on the Entra Groups sheet) ===
if ($NamingPrefix) {
    Start-AuditPhase '1C - Prefix discovery'
    Write-Host "`nPhase 1C - Discover groups by naming prefix: '$NamingPrefix'" -ForegroundColor Cyan
    $esc = $NamingPrefix -replace "'", "''"
    $pg = @(Invoke-WithRetry -Description "Groups by prefix '$NamingPrefix'" -Operation {
            Get-MgGroup -Filter "startsWith(displayName, '$esc')" -Property $groupProperties -PageSize 999 -All -ErrorAction Stop
        })
    $pgTotal = $pg.Count
    Write-Host "Groups matching '$NamingPrefix': $pgTotal" -ForegroundColor Green
    for ($pgi = 0; $pgi -lt $pgTotal; $pgi++) {
        $g = $pg[$pgi]
        $gid = [string](Get-PropertyValue $g 'Id')
        if (-not $gid) { continue }
        $gname = Coalesce (Get-PropertyValue $g 'DisplayName') $gid
        Write-Progress -Id 11 -Activity "Phase 1C - Discover groups by naming prefix '$NamingPrefix'" -Status "[$($pgi+1)/$pgTotal] $gname" -PercentComplete ([int](($pgi + 1) / [Math]::Max($pgTotal, 1) * 100))
        $null = $script:prefixDiscoveredGroups.Add($gid)
        Set-GroupDetail $g
        if (-not $script:roleAssignmentGroupMap.ContainsKey($gid)) {
            $script:roleAssignmentGroupMap[$gid] = [PSCustomObject]@{
                GroupId   = $gid
                GroupName = $gname
                Roles     = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
            $totalPrefixGroupsAdded++
        }
    }
    Write-Progress -Id 11 -Activity "Phase 1C - Discover groups by naming prefix '$NamingPrefix'" -Completed
    $groupTargets = @($script:roleAssignmentGroupMap.Values | Sort-Object GroupName, GroupId)
    Write-Host "Prefix groups added: $totalPrefixGroupsAdded; total: $($groupTargets.Count)" -ForegroundColor Green
}
# === Phase 1D: access package to group mapping ===
Start-AuditPhase '1D - Access packages'
Write-Host "`nPhase 1D - Access package lookup for group labeling" -ForegroundColor Cyan
try {
    $aps = @(Invoke-WithRetry -Description 'Access package assignments' -Operation {
            Get-MgEntitlementManagementAssignment -Filter "state eq 'Delivered'" -ExpandProperty 'target', 'accessPackage' -All -ErrorAction Stop
        })
    $packageNames = @{}
    foreach ($a in $aps) {
        $t = Get-PropertyValue $a 'target'
        $ap = Get-PropertyValue $a 'accessPackage'
        $tid = Coalesce (Get-PropertyValue $t 'objectId') (Get-PropertyValue $t 'id')
        $apn = [string](Get-PropertyValue $ap 'displayName')
        $apId = [string](Coalesce (Get-PropertyValue $ap 'id') (Get-PropertyValue $a 'accessPackageId'))
        if ($tid -and $apn -and $apId) {
            $packageNames[$apId] = $apn
            Add-UniqueMapValue -Map $script:userAccessPackageMap -Key $tid -Value $apId
        }
    }
    $aps = $null
    $packageRequests = @(foreach ($apId in $packageNames.Keys) {
            @{ Key = $apId; Url = "/identityGovernance/entitlementManagement/accessPackages/${apId}?`$expand=resourceRoleScopes(`$expand=role,scope)" }
        })
    $packageDetails = Get-GraphBatchResponseMap $packageRequests v1.0 'Delivered access packages'
    foreach ($apId in $packageDetails.Keys) {
        $detail = $packageDetails[$apId]
        if ($detail.status -ne 200) { continue }
        foreach ($rs in $detail.body.resourceRoleScopes) {
            $role = Get-PropertyValue $rs 'role'
            $scope = Get-PropertyValue $rs 'scope'
            $resource = Get-PropertyValue $role 'resource'
            $origins = foreach ($item in $role, $scope, $resource) { Get-PropertyValue $item 'originSystem' }
            $groupId = Coalesce (Get-PropertyValue $scope 'originId') (Get-PropertyValue $resource 'originId')
            if ($origins -contains 'AadGroup' -and $groupId) {
                Add-UniqueMapValue -Map $script:groupAccessPackageMap -Key $groupId -Value $apId
            }
        }
    }
    $packageDetails = $null
    Write-Host "Users with access packages: $($script:userAccessPackageMap.Count); groups linked: $($script:groupAccessPackageMap.Count)" -ForegroundColor Green
} catch { Write-CollectionFailure "Access package lookup failed: $($_.Exception.Message)" }
# === Phase 2: transitive group membership enumeration (+ PIM-for-Groups eligible members) ===
Start-AuditPhase '2 - Group membership'
Write-Host "`nPhase 2 - Group membership enumeration" -ForegroundColor Cyan
if (-not $groupTargets.Count) { Write-Warning 'No group principals discovered. Membership phase skipped.' }
else {
    $gtTotal = $groupTargets.Count
    $totalUserHits = 0
    $groupClock = [Diagnostics.Stopwatch]::StartNew()
    for ($i = 0; $i -lt $gtTotal; $i += $BatchSize) {
        $end = [math]::Min($gtTotal, $i + $BatchSize)
        $targets = $groupTargets[$i..($end - 1)]
        $eta = if ($i) { [int]($groupClock.Elapsed.TotalSeconds / $i * ($gtTotal - $i)) } else { -1 }
        Write-Progress -Id 20 -Activity 'Phase 2 - Group membership enumeration' -Status "[$i/$gtTotal] groups completed; $totalUserHits memberships" -PercentComplete ($i / $gtTotal * 100) -SecondsRemaining $eta
        Read-GroupMembers -GroupIds $targets.GroupId
        Read-GroupPim -GroupIds $targets.GroupId
        foreach ($gt in $targets) {
            if ($script:phase) { $groupStart = $groupClock.ElapsedMilliseconds }
            $gtId = [string]$gt.GroupId
            $members = $script:groupMemberUserMap[$gtId]
            if ($null -ne $members) {
                $totalUserHits += $members.Count
                if ($script:groupActiveRoleMap.ContainsKey($gtId)) { $script:standingGroupUsers.UnionWith($members) }
            }
            $hasPackage = $script:groupAccessPackageMap.ContainsKey($gtId)
            $script:membershipLabelGroupId[$gt.GroupName] = $gtId
            foreach ($source in $members, $script:groupPimEligibleMemberMap[$gtId]) {
                foreach ($mid in $source) {
                    if (-not $script:userMembershipMap.ContainsKey($mid)) {
                        $script:userMembershipMap[$mid] = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    }
                    $label = if ($hasPackage) { Get-GroupMembershipLabel -UserId $mid -GroupTarget $gt } else { $gt.GroupName }
                    $null = $script:userMembershipMap[$mid].Add($label)
                    foreach ($rn in $gt.Roles) { Add-UniqueMapValue -Map $script:userRoleMap -Key $mid -Value $rn }
                }
            }
            if ($script:phase -and $groupClock.ElapsedMilliseconds - $groupStart -gt $script:phase.GroupMs) {
                $script:phase.GroupMs = $groupClock.ElapsedMilliseconds - $groupStart
                $script:phase.Group = $gtId
            }
        }
        if ($PerformanceDiagnostics) { Write-Host "  $end/$gtTotal groups, $totalUserHits user memberships; elapsed $($groupClock.Elapsed.ToString('hh\:mm\:ss'))" -ForegroundColor DarkGray }
    }
    Write-Progress -Id 20 -Activity 'Phase 2 - Group membership enumeration' -Completed
    Write-Host "Phase 2 complete: $gtTotal groups processed, $totalUserHits user membership hits." -ForegroundColor Green
}
# === Phase 2A: Azure RBAC + PIM for Azure resources sweep (group AND user principals) ===
# Runs before enrichment so users whose only privilege is in Azure still reach the admin sheets. Every management group and enabled subscription is read (or just -AzureSubscriptionId); each scope also returns resource-group and resource-level assignments beneath it.
# ARM roleAssignmentScheduleInstances returns PERMANENT assignments too, and an activated PIM role ALSO materialises in roleAssignments. Only an OPEN-ENDED 'Assigned' row (no endDateTime) is permanent RBAC; admin-assigned TIME-BOUND actives are PIM.
function ConvertTo-UtcDateTime {
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $parsed = [datetime]::MinValue
    if ($Value -and [datetime]::TryParse([string]$Value, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$parsed)) { return $parsed }
    $null
}
function Test-CurrentAzureSchedule {
    param($Properties, [ValidateSet('Eligible', 'Active')][string]$Kind)
    $status = [string](Get-PropertyValue $Properties 'status')
    if ($status -and $status -notin 'Accepted', 'Granted', 'Provisioned') { return $false }
    $now = (Get-Date).ToUniversalTime()
    $start = ConvertTo-UtcDateTime (Get-PropertyValue $Properties 'startDateTime')
    $end = ConvertTo-UtcDateTime (Get-PropertyValue $Properties 'endDateTime')
    if ($start -and $start -gt $now) { return $false }
    if ($end -and $end -le $now) { return $false }
    $true
}
function Add-AzureAccess {
    param(
        [Parameter(Mandatory)]$Item,
        [Parameter(Mandatory)][ValidateSet('Permanent', 'Eligible', 'Active')][string]$Kind,
        [switch]$Resolved
    )
    $props = Get-PropertyValue $Item 'properties'
    if (-not $props) { return }
    $id = [string](Get-PropertyValue $props 'principalId')
    if (-not $id) { return }
    if ($Kind -in 'Eligible', 'Active' -and -not (Test-CurrentAzureSchedule -Properties $props -Kind $Kind)) { return }
    if ($Kind -eq 'Active' -and ([string](Get-PropertyValue $props 'assignmentType')) -ieq 'Assigned' -and -not (Get-PropertyValue $props 'endDateTime')) { return }
    $assignmentId = [string](Get-PropertyValue $Item 'id')
    if (-not $Resolved -and $assignmentId -and -not $script:azureSeenAssignmentIds.Add("${Kind}|$assignmentId")) { return }  # the same assignment is returned again when a parent scope is queried
    $ptype = [string](Get-PropertyValue $props 'principalType')
    if ($ptype) { $script:azurePrincipalTypeCache[$id] = $ptype }
    elseif ($bulkUserLookup.ContainsKey($id)) { $ptype = 'user' }
    elseif ($script:groupDetailCache.ContainsKey($id)) { $ptype = 'group' }
    elseif ($script:azurePrincipalTypeCache.ContainsKey($id)) { $ptype = $script:azurePrincipalTypeCache[$id] }
    else {
        if (-not $script:pendingAzure.ContainsKey($id)) {
            $script:pendingAzure[$id] = [Collections.Generic.List[object]]::new()
        }
        $script:pendingAzure[$id].Add(@{ Item = $Item; Kind = $Kind })
        return
    }
    $target = if ($ptype -match '(?i)group') { $azureGroupAccessMap } elseif ($ptype -match '(?i)user') { $azureUserAccessMap } elseif ($ptype -match '(?i)serviceprincipal') { $azureSpAccessMap } else { return }
    if (-not $target.ContainsKey($id)) {
        $target[$id] = [PSCustomObject]@{
            Permanent  = [System.Collections.Generic.List[string]]::new()
            Eligible   = [System.Collections.Generic.List[string]]::new()
            Active     = [System.Collections.Generic.List[string]]::new()
            Scopes     = [System.Collections.Generic.List[string]]::new()
            Privileged = [System.Collections.Generic.List[string]]::new()
            Activated  = [System.Collections.Generic.List[string]]::new()
            PermanentRecords = [System.Collections.Generic.List[object]]::new()
            PimOriginAssignmentIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        }
    }
    $rid = (([string](Get-PropertyValue $props 'roleDefinitionId')) -split '/')[-1]
    $role = if ($azureRoleNameById.ContainsKey($rid)) { $azureRoleNameById[$rid] } else { $rid }
    $scope = [string](Coalesce (Get-PropertyValue $props 'scope') (Get-PropertyValue $Item 'id'))
    $pair = "$role @ $scope"
    $null = $target[$id].$Kind.Add($pair)
    if ($Kind -eq 'Permanent') {
        $null = $target[$id].PermanentRecords.Add([PSCustomObject]@{ Pair = $pair; AssignmentId = $assignmentId })
    } else {
        $originId = [string](Get-PropertyValue $props 'originRoleAssignmentId')
        if ($originId) { $null = $target[$id].PimOriginAssignmentIds.Add($originId) }
    }
    if ($Kind -eq 'Active' -and ([string](Get-PropertyValue $props 'assignmentType')) -ieq 'Activated') { $null = $target[$id].Activated.Add($pair) }
    $null = $target[$id].Scopes.Add($scope)
    if ($AzurePrivilegedRoleArray -contains $role) { $null = $target[$id].Privileged.Add($pair) }
}
function Resolve-AzurePrincipals {
    $missing = @($script:pendingAzure.Keys | Where-Object { -not $script:azurePrincipalTypeCache.ContainsKey($_) })
    for ($i = 0; $i -lt $missing.Count; $i += 1000) {
        $body = @{ ids = @($missing[$i..([math]::Min($i + 1000, $missing.Count) - 1)]) } | ConvertTo-Json -Compress
        $objects = Invoke-WithRetry -Description 'Azure principal types' -Operation {
            Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/directoryObjects/getByIds' -Body $body -ContentType 'application/json' -ErrorAction Stop
        }
        foreach ($obj in $objects.value) { $script:azurePrincipalTypeCache[$obj.id] = $obj['@odata.type'] }
    }
    foreach ($id in $script:pendingAzure.Keys) {
        if (-not $script:azurePrincipalTypeCache[$id]) {
            Write-CollectionFailure "Azure principal $id could not be resolved."
            continue
        }
        foreach ($entry in $script:pendingAzure[$id]) { Add-AzureAccess @entry -Resolved }
    }
    $script:pendingAzure.Clear()
}
# Pairs are 'role @ scope' with an optional ' [assignment path]' suffix.
function Test-AzureTier0Pair {
    param([string]$Pair)
    $role, $rest = $Pair -split ' @ ', 2
    $scope = if ($rest) { ($rest -split ' \[', 2)[0].Trim() } else { '' }
    $AzureTier0RoleArray -contains $role -and $scope -match '^(/|/subscriptions/[^/]+|/providers/Microsoft\.Management/managementGroups/[^/]+)$'
}
function Get-AzureTier {
    param([string[]]$Pairs)
    $p = @($Pairs | Where-Object { $_ })
    if (-not $p.Count) { return '' }
    if (@($p | Where-Object { Test-AzureTier0Pair $_ }).Count) { return 'Azure Tier 0' }
    if (@($p | Where-Object { $AzurePrivilegedRoleArray -contains ($_ -split ' @ ')[0] }).Count) { return 'Privileged' }
    'Other'
}
# Permanent plus admin-assigned active pairs; a JIT activation of an eligible assignment is not standing access.
function Get-AzureStandingPairs {
    param([Parameter(Mandatory)]$Access)
    $jit = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Access.Activated), [System.StringComparer]::OrdinalIgnoreCase)
    @(@(Get-AzurePermanentPairs -Access $Access) + @($Access.Active | Where-Object { -not $jit.Contains($_) }) | Sort-Object -Unique)
}
# ARM rules carry their settings at the top level; wrapping them as AdditionalProperties lets the Entra policy parsers read them unchanged.
function Get-AzureRolePolicyRow {
    param(
        [Parameter(Mandatory)]$Item,
        [Parameter(Mandatory)][string]$Scope,
        [Parameter(Mandatory)][string]$RoleName
    )
    $props = Get-PropertyValue $Item 'properties'
    $rules = @(Get-PropertyValue $props 'effectiveRules' | Where-Object { $_ })
    $policyId = [string](Get-PropertyValue $props 'policyId')
    if (-not $rules.Count -and $policyId) {
        try {
            if (-not $script:azurePolicyRules.ContainsKey($policyId)) {
                $pol = Invoke-WithRetry -Description 'Azure role policy rules' -Service ARM -Operation {
                    Invoke-RestMethod -Method GET -Uri "https://management.azure.com${policyId}?api-version=2020-10-01" -Headers @{ Authorization = "Bearer $(Get-ArmToken)" } -ErrorAction Stop
                }
                $pp = Get-PropertyValue $pol 'properties'
                $rules = @(Get-PropertyValue $pp 'effectiveRules' | Where-Object { $_ })
                if (-not $rules.Count) { $rules = @(Get-PropertyValue $pp 'rules' | Where-Object { $_ }) }
                $script:azurePolicyRules[$policyId] = $rules
            }
            $rules = $script:azurePolicyRules[$policyId]
        } catch {
            Write-CollectionFailure "Azure role policy lookup failed for $RoleName at ${Scope}: $($_.Exception.Message)"
        }
    }
    $wrapped = @($rules | ForEach-Object { [PSCustomObject]@{ Id = [string](Get-PropertyValue $_ 'id'); AdditionalProperties = $_ } })
    $s = Get-RolePolicySummary -Policy ([PSCustomObject]@{ Policy = [PSCustomObject]@{ Rules = $wrapped } })
    $maxActivation = [string](Get-Path (Get-PolicyRuleById $wrapped 'Expiration_EndUser_Assignment') 'AdditionalProperties.maximumDuration')
    $approvalValue = Get-Path (Get-PolicyRuleById $wrapped 'Approval_EndUser_Assignment') 'AdditionalProperties.setting.isApprovalRequired'
    $approval = if ($null -eq $approvalValue) { 'Unknown' } elseif ($approvalValue -eq $true) { 'Yes' } else { 'No' }
    $object = "$RoleName @ $Scope"
    $isTier0Role = $AzureTier0RoleArray -contains $RoleName
    $rowIssues = [System.Collections.Generic.List[string]]::new()
    if ($isTier0Role -and $s.MfaRequired -eq 'No') {
        $d = 'The PIM policy does not require MFA on activation.'
        $null = $rowIssues.Add($d)
        Add-Finding -CheckId 'AZ-PIM-POLICY-MFA' -Severity 'High' -Area 'Azure role policy' -Object $object -Detail $d -Remediation 'Require Azure MFA (or an authentication context) on activation.'
    }
    if ([string]$s.PermanentActiveAllowed -like 'Yes*') {
        $d = "The PIM policy permits permanent active assignments ($($s.PermanentActiveAllowed))."
        $null = $rowIssues.Add($d)
        Add-Finding -CheckId 'AZ-PIM-POLICY-PERMANENT-ACTIVE' -Severity 'High' -Area 'Azure role policy' -Object $object -Detail $d -Remediation 'Require expiration for active assignments.'
    }
    if ($isTier0Role -and $approval -eq 'No') {
        $d = 'The PIM policy does not require approval to activate.'
        $null = $rowIssues.Add($d)
        Add-Finding -CheckId 'AZ-PIM-POLICY-APPROVAL' -Severity 'Medium' -Area 'Azure role policy' -Object $object -Detail $d -Remediation 'Require approval to activate, with Tier 0 approvers.'
    }
    [PSCustomObject]@{
        'Scope'                      = $Scope
        'Role'                       = $RoleName
        'Max activation'             = $(if ($maxActivation) { $maxActivation } elseif ($rules.Count) { 'Not Configured' } else { 'Unknown' })
        'MFA required'               = $s.MfaRequired
        'Justification required'     = $s.JustificationRequired
        'Approval required'          = $approval
        'Permanent eligible allowed' = $s.PermanentEligibleAllowed
        'Permanent active allowed'   = $s.PermanentActiveAllowed
        'Notification rules'         = $s.Notifications
        'issues'                     = ($rowIssues -join "`n`n")
    }
}
# --- Azure context validation --- Az persists context METADATA to disk (AutoSave) but the MSAL token cache is PER PROCESS, so a saved context can name the right tenant while this session holds no usable token, producing SharedTokenCacheCredential failures and an empty sheet. Prove the context by actually acquiring an ARM token; on failure clear it and sign in interactively.
function Assert-AzureReady {
    param([Parameter(Mandatory)][string]$TenantId, [string]$SubscriptionId)
    $ctx = try { Get-AzContext -ErrorAction SilentlyContinue } catch { $null }
    $ctxTenant = if ($ctx) { [string](Get-Path $ctx 'Tenant.Id') } else { '' }
    # App sign-in reuses only a context of the same app.
    if ($ctx -and $ctxTenant -eq $TenantId -and (-not $UseAppAuth -or [string](Get-Path $ctx 'Account.Id') -eq $ClientId)) {
        try {
            $null = Get-ArmToken
            Write-Host "  Reusing existing Azure context: $([string](Get-Path $ctx 'Account.Id'))" -ForegroundColor DarkGray
            return
        } catch {
            Write-Host "  Saved Azure context holds no usable token in this process ($($_.Exception.Message.Split([Environment]::NewLine)[0])). Signing in..." -ForegroundColor Yellow
            try {
                Clear-AzContext -Scope Process -Force -ErrorAction SilentlyContinue | Out-Null
            } catch {
                Write-Verbose "Clear-AzContext failed: $($_.Exception.Message)"
            }
        }
    }
    Write-Host "  Signing in to Azure (tenant $TenantId)..." -ForegroundColor Yellow
    $azParams = @{ Tenant = $TenantId }
    if ($SubscriptionId) { $azParams.Subscription = $SubscriptionId }
    if ($UseAppAuth) {
        # Process scope keeps the app's context out of the saved Az profile used by interactive runs.
        $azParams += @{ ServicePrincipal = $true; ApplicationId = $ClientId; CertificateThumbprint = $CertificateThumbprint; Scope = 'Process' }
    }
    Connect-AzAccount @azParams -ErrorAction Stop | Out-Null
    $null = Get-ArmToken  # fail loudly here rather than silently returning an empty sheet
}
# Only a role in $AzurePrivilegedRoleArray brings a user into the admin pipeline; any other Azure access is still listed for users already in it.
function Add-UserAzureAccess {
    param(
        [Parameter(Mandatory)][string]$UserId,
        [string[]]$Pairs,
        [Parameter(Mandatory)][string]$Path
    )
    foreach ($p in @($Pairs)) {
        if (-not $p) { continue }
        Add-UniqueMapValue -Map $script:userAzureAccessMap -Key $UserId -Value "$p [$Path]"
        if ($AzurePrivilegedRoleArray -contains ($p -split ' @ ')[0]) {
            $null = $script:azurePrivilegedUserIds.Add($UserId)
            if (-not $script:userMembershipMap.ContainsKey($UserId)) {
                $script:userMembershipMap[$UserId] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            }
        }
    }
}
Start-AuditPhase '2A - Azure RBAC and PIM'
Write-Host "`nPhase 2A - Azure RBAC/PIM sweep (groups + users)" -ForegroundColor Cyan
$script:azureSeenAssignmentIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$script:azurePrincipalTypeCache = @{}
$script:pendingAzure, $script:azurePolicyRules = @{}, @{}
$haveBuiltInRoles = $false
$azurePolicyRows = [System.Collections.Generic.List[object]]::new()
$rootScopeStatus = 'not checked (Azure sweep did not run)'
try {
    $azTenantId = [string](Get-MgContext).TenantId
    Assert-AzureReady -TenantId $azTenantId -SubscriptionId $AzureSubscriptionId
    Update-AzConfig -DisplayBreakingChangeWarning $false -Scope Process -WarningAction SilentlyContinue | Out-Null  # silence Az upcoming-breaking-change noise, this session only
    $azScopes = [System.Collections.Generic.List[string]]::new()
    if (-not $AzureSubscriptionId) {
        try {
            foreach ($mg in @(Get-AzManagementGroup -ErrorAction Stop)) {
                $mgName = [string](Get-PropertyValue $mg 'Name')
                if ($mgName) { $null = $azScopes.Add("/providers/Microsoft.Management/managementGroups/$mgName") }
            }
        } catch {
            Write-CollectionFailure "Management group enumeration failed (management-group scopes skipped): $($_.Exception.Message)"
        }
    }
    $subIds = if ($AzureSubscriptionId) { @($AzureSubscriptionId) } else {
        try {
            @(Get-AzSubscription -TenantId $azTenantId -ErrorAction Stop | Where-Object { [string]$_.State -eq 'Enabled' } | ForEach-Object { [string]$_.Id })
        } catch {
            Write-CollectionFailure "Subscription enumeration failed: $($_.Exception.Message)"
            @()
        }
    }
    foreach ($s in $subIds) {
        if ($s) { $null = $azScopes.Add("/subscriptions/$s") }
    }
    Write-Host "Azure scopes to sweep: $($azScopes.Count) ($(@($azScopes | Where-Object { $_ -like '/subscriptions/*' }).Count) subscription(s), $(@($azScopes | Where-Object { $_ -like '/providers/*' }).Count) management group(s))" -ForegroundColor Green
    if (-not $azScopes.Count) {
        $azureSweepError = 'No management groups or subscriptions could be enumerated - check the account has at least Reader at a management group or subscription.'
        Write-CollectionFailure "Azure scope discovery failed: $azureSweepError"
    }
    $scopeTotal = $azScopes.Count
    for ($si = 0; $si -lt $scopeTotal; $si++) {
        $scope = $azScopes[$si]
        Write-Progress -Id 30 -Activity 'Azure RBAC/PIM sweep' -Status "[$($si+1)/$scopeTotal] $scope" -PercentComplete ([int](($si + 1) / [Math]::Max($scopeTotal, 1) * 100))
        Write-Host "  Scope: $scope" -ForegroundColor DarkGray
        try {
            $definitions = @(Invoke-WithRetry -Service ARM -Description 'Azure role definitions' -Operation {
                    if ($haveBuiltInRoles) { Get-AzRoleDefinition -Scope $scope -Custom -ErrorAction Stop }
                    else { Get-AzRoleDefinition -Scope $scope -ErrorAction Stop }
                })
            foreach ($definition in $definitions) {
                $defId = [string](Get-PropertyValue $definition 'Id')
                if ($defId) { $azureRoleNameById[$defId] = [string](Get-PropertyValue $definition 'Name') }
            }
            if ($definitions.Count) { $haveBuiltInRoles = $true }
        } catch {
            Write-CollectionFailure "Role definition lookup failed at ${scope}: $($_.Exception.Message)"
        }
        foreach ($item in @(Get-AzRestCollection -Uri "https://management.azure.com$scope/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01" -Activity "Permanent role assignments $scope" -Quiet)) {
            Add-AzureAccess -Item $item -Kind 'Permanent'
        }
        foreach ($item in @(Get-AzRestCollection -Uri "https://management.azure.com$scope/providers/Microsoft.Authorization/roleEligibilityScheduleInstances?api-version=2020-10-01" -Activity "PIM eligible schedules $scope" -Quiet)) {
            Add-AzureAccess -Item $item -Kind 'Eligible'
        }
        foreach ($item in @(Get-AzRestCollection -Uri "https://management.azure.com$scope/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01" -Activity "PIM active schedules $scope" -Quiet)) {
            Add-AzureAccess -Item $item -Kind 'Active'
        }
        foreach ($item in @(Get-AzRestCollection -Uri "https://management.azure.com$scope/providers/Microsoft.Authorization/roleManagementPolicyAssignments?api-version=2020-10-01" -Activity "PIM role policies $scope" -Quiet)) {
            $props = Get-PropertyValue $item 'properties'
            $rid = (([string](Get-PropertyValue $props 'roleDefinitionId')) -split '/')[-1]
            $policyScope = [string](Get-PropertyValue $props 'scope')
            if (-not $AzurePolicyRoleIds.Contains($rid.ToLowerInvariant()) -or ($policyScope -and $policyScope -ine $scope)) { continue }
            $null = $azurePolicyRows.Add((Get-AzureRolePolicyRow -Item $item -Scope $scope -RoleName $AzurePolicyRoleIds[$rid.ToLowerInvariant()]))
        }
    }
    Write-Progress -Id 30 -Activity 'Azure RBAC/PIM sweep' -Completed
    # Root scope (/) is readable only with elevated access; elevation grants User Access Administrator there.
    try {
        $rootItems = @(Get-AzRestCollection -Uri 'https://management.azure.com/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=atScope()' -Activity 'Root role assignments' -Quiet -ThrowOnFailure)
        $rootUaa = 0
        foreach ($item in $rootItems) {
            $props = Get-PropertyValue $item 'properties'
            if ([string](Get-PropertyValue $props 'scope') -ne '/') { continue }
            Add-AzureAccess -Item $item -Kind 'Permanent'
            if (([string](Get-PropertyValue $props 'roleDefinitionId')) -notlike "*/$UserAccessAdministratorRoleId") { continue }
            $rootUaa++
            $principal = [string](Get-PropertyValue $props 'principalId')
            $label = if ($bulkUserLookup.ContainsKey($principal)) {
                [string](Coalesce (Get-PropertyValue $bulkUserLookup[$principal] 'userPrincipalName') $principal)
            } else { $principal }
            Add-Finding -CheckId 'AZ-ROOT-ELEVATED' -Severity 'Critical' -Area 'Azure RBAC' -Object $label -Detail 'User Access Administrator at the root scope (/), which controls access to every management group and subscription. This is normally left behind by "Access management for Azure resources" (elevated access).' -Remediation 'Remove the root-scope assignment (turn off elevated access) as soon as the task is done.'
        }
        $rootScopeStatus = "readable: $rootUaa User Access Administrator assignment(s) at /"
    } catch {
        $msg = "$($_.Exception.Message) $(if ($_.ErrorDetails) { $_.ErrorDetails.Message })"
        $rootScopeStatus = if ($msg -match '403|Forbidden|AuthorizationFailed') { 'not readable (requires elevated access)' } else { "not readable: $($_.Exception.Message)" }
    }
    Resolve-AzurePrincipals
    Write-Host "Root scope (/): $rootScopeStatus" -ForegroundColor DarkGray
    Write-Host "Azure role policy rows: $($azurePolicyRows.Count)" -ForegroundColor Green
    Write-Host "Azure principals with access: $($azureGroupAccessMap.Count) group(s), $($azureUserAccessMap.Count) user(s) and $($azureSpAccessMap.Count) service principal(s) assigned directly" -ForegroundColor Green
} catch {
    $azureSweepError = [string]$_.Exception.Message
    Write-CollectionFailure "Azure RBAC/PIM sweep failed: $azureSweepError"
}
$azureKindLabel = @{ Permanent = 'permanent'; Active = 'PIM active'; Eligible = 'PIM eligible' }
Read-GroupMembers -GroupIds @($azureGroupAccessMap.Keys)
Read-GroupPim -GroupIds @($azureGroupAccessMap.Keys)
foreach ($gid in @($azureGroupAccessMap.Keys)) {
    $a = $azureGroupAccessMap[$gid]
    $gname = (Get-GroupDetail -GroupId $gid).Name
    $byKind = @{
        Permanent = @(Get-AzurePermanentPairs -Access $a)
        Active    = @($a.Active | Sort-Object -Unique)
        Eligible  = @($a.Eligible | Sort-Object -Unique)
    }
    $memberIds = @(if ($script:groupMemberUserMap.ContainsKey($gid)) { $script:groupMemberUserMap[$gid] })
    $pimEligibleIds = @(Get-GroupPimEligibleMemberIds -GroupId $gid)
    $tier0Standing = @(Get-AzureStandingPairs -Access $a | Where-Object { Test-AzureTier0Pair $_ })
    if ($tier0Standing.Count -and $memberIds.Count -and $script:pimGroupEnabledCache[$gid] -eq $false) {
        Add-Finding -CheckId 'AZ-TIER0-STANDING' -Severity 'Critical' -Area 'Azure RBAC' -Object $gname -Detail "Group without PIM for Groups gives $($memberIds.Count) member(s) standing Azure Tier 0 access: $($tier0Standing -join '; ')." -Remediation 'Make the assignment eligible (PIM for Azure resources), or enable PIM for Groups and make members eligible.'
    }
    foreach ($k in $byKind.Keys) {
        foreach ($uid in $memberIds) {
            Add-UserAzureAccess -UserId $uid -Pairs $byKind[$k] -Path "group: $gname, $($azureKindLabel[$k])"
        }
        foreach ($uid in $pimEligibleIds) {
            Add-UserAzureAccess -UserId $uid -Pairs $byKind[$k] -Path "group: $gname (PIM-eligible member), $($azureKindLabel[$k])"
        }
    }
}
foreach ($uid in @($azureUserAccessMap.Keys)) {
    $a = $azureUserAccessMap[$uid]
    $perm = @(Get-AzurePermanentPairs -Access $a)
    Add-UserAzureAccess -UserId $uid -Pairs $perm -Path 'direct, permanent'
    Add-UserAzureAccess -UserId $uid -Pairs @($a.Active | Sort-Object -Unique) -Path 'direct, PIM active'
    Add-UserAzureAccess -UserId $uid -Pairs @($a.Eligible | Sort-Object -Unique) -Path 'direct, PIM eligible'
    $upn = if ($bulkUserLookup.ContainsKey($uid)) {
        [string](Coalesce (Get-PropertyValue $bulkUserLookup[$uid] 'userPrincipalName') $uid)
    } else { $uid }
    if ($ServiceAccountPrefix -and $upn.StartsWith($ServiceAccountPrefix, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
    $tier0Standing = @(Get-AzureStandingPairs -Access $a | Where-Object { Test-AzureTier0Pair $_ })
    if ($tier0Standing.Count) {
        Add-Finding -CheckId 'AZ-TIER0-STANDING' -Severity 'Critical' -Area 'Azure RBAC' -Object $upn -Detail "User holds standing (permanent or admin-assigned active) Azure Tier 0 access directly: $($tier0Standing -join '; ')." -Remediation 'Replace with an eligible PIM for Azure resources assignment, preferably to a PIM-enabled group.'
    }
    foreach ($p in $perm) {
        $msg = "$upn is directly assigned a permanent (non-PIM) Azure role: $p (use PIM for Azure resources, preferably through a group)."
        Add-UniqueMapValue -Map $script:userAzureIssueMap -Key $uid -Value $msg
        Add-Finding -CheckId 'AZ-USER-DIRECT-PERMANENT' -Severity $(if ($AzurePrivilegedRoleArray -contains ($p -split ' @ ')[0]) { 'High' } else { 'Low' }) -Area 'Azure RBAC' -Object $upn -Detail $msg -Remediation 'Replace with an eligible PIM for Azure resources assignment, preferably to a group.'
    }
}
Write-Host "Users with privileged Azure access: $($script:azurePrivilegedUserIds.Count)" -ForegroundColor Green
# === Phase 2B: inject No-MFA users into the enrichment set ===
Write-Host "`nPhase 2B - Injecting No MFA users into enrichment pipeline" -ForegroundColor Cyan
$noMfaInjected = 0
foreach ($id in $script:noMfaUserIds) {
    if (-not $script:userMembershipMap.ContainsKey($id)) {
        $script:userMembershipMap[$id] = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $noMfaInjected++
    }
}
Write-Host "No MFA injected: $noMfaInjected (already-in-pipeline: $($script:noMfaUserIds.Count - $noMfaInjected))" -ForegroundColor Green
# Prefix-only users remain in group membership. Only account worksheets consume manager and other-group details.
$uniqueUserCount = $script:userMembershipMap.Count
$allUserIds = @($script:userMembershipMap.Keys | Where-Object {
        $script:userRoleMap.ContainsKey($_) -or $script:azurePrivilegedUserIds.Contains($_) -or $script:noMfaUserIds.Contains($_)
    } | Sort-Object)
Write-Host "Unique users for enrichment: $($allUserIds.Count) of $uniqueUserCount" -ForegroundColor Green
# --- Workload identities (Phase 2C) ---
# Entra role assignments of service principals (and other non-user principals, such as agent identities), direct or through a role-assignable
# group: service principal ID -> list of { Role, Tier, Kind, Window, Path }.
function Get-WorkloadEntraRoles {
    param(
        [object[]]$Active,
        [object[]]$Eligible
    )
    $map = @{}
    foreach ($pair in @(@{ Items = $Active; Kind = 'active' }, @{ Items = $Eligible; Kind = 'eligible' })) {
        foreach ($a in @($pair.Items | Where-Object { $_ })) {
            $principalType = Get-PrincipalType $a
            $principalId = [string](Get-PrincipalId $a)
            if (-not $principalType -or -not $principalId -or $principalType -eq 'user') { continue }
            $path = 'direct'
            $spIds = @($principalId)
            if ($principalType -eq 'group') {
                $path = "group: $(Coalesce (Get-DisplayName (Get-PropertyValue $a 'Principal')) $principalId)"
                $spIds = @(if ($script:groupSpMemberMap.ContainsKey($principalId)) { $script:groupSpMemberMap[$principalId] })
            }
            $roleName = [string](Get-RoleNameFromAssignment $a)
            foreach ($spId in $spIds) {
                if (-not $map.ContainsKey($spId)) { $map[$spId] = [System.Collections.Generic.List[object]]::new() }
                $null = $map[$spId].Add([PSCustomObject]@{
                        Role   = $roleName
                        Tier   = Get-Risk $roleName
                        Kind   = $pair.Kind
                        Window = Get-EntraAssignmentWindow $a
                        Path   = $path
                    })
            }
        }
    }
    $map
}
# A SAML token-signing certificate (its Sign key, Verify key and key password share one customKeyIdentifier) signs tokens for users and is
# not an app credential, so it is skipped.
function Get-WorkloadCredentials {
    param(
        $Object,
        [Parameter(Mandatory)][string]$Source
    )
    if ($null -eq $Object) { return }
    $keys = @(Get-PropertyValue $Object 'keyCredentials' | Where-Object { $_ })
    $samlIds = @($keys | Where-Object { ([string](Get-PropertyValue $_ 'usage')) -ieq 'Sign' } | ForEach-Object { [string](Get-PropertyValue $_ 'customKeyIdentifier') } | Where-Object { $_ })
    $all = @(@($keys | ForEach-Object { @{ Credential = $_; Type = 'certificate' } }) + @(Get-PropertyValue $Object 'passwordCredentials' | Where-Object { $_ } | ForEach-Object { @{ Credential = $_; Type = 'secret' } }))
    foreach ($c in $all) {
        $keyId = [string](Get-PropertyValue $c.Credential 'customKeyIdentifier')
        if ($keyId -and $samlIds -contains $keyId) { continue }
        $start = ConvertTo-UtcDateTime (Get-PropertyValue $c.Credential 'startDateTime')
        $end = ConvertTo-UtcDateTime (Get-PropertyValue $c.Credential 'endDateTime')
        [PSCustomObject]@{
            Source = $Source
            Type   = $c.Type
            End    = $end
            Days   = $(if ($start -and $end) { [int][Math]::Round(($end - $start).TotalDays) } else { $null })
        }
    }
}
function Format-CredentialCount {
    param([object[]]$Items)
    @(foreach ($source in @($Items | ForEach-Object { $_.Source } | Sort-Object -Unique)) {
            $counts = foreach ($type in 'secret', 'certificate') {
                $n = @($Items | Where-Object { $_.Source -eq $source -and $_.Type -eq $type }).Count
                if ($n) { "$n $type$(if ($n -ne 1) { 's' })" }
            }
            "${source}: $($counts -join ', ')"
        }) -join '; '
}
function Get-ServicePrincipalLastSignIn {
    param($Activity)
    if ($null -eq $Activity) { return $null }
    $dates = [System.Collections.Generic.List[datetime]]::new()
    $paths = @(
        'lastSignInDateTime'
        'lastSignInActivity.lastSignInDateTime'
        'delegatedClientSignInActivity.lastSignInDateTime'
        'delegatedResourceSignInActivity.lastSignInDateTime'
        'applicationAuthenticationClientSignInActivity.lastSignInDateTime'
        'applicationAuthenticationResourceSignInActivity.lastSignInDateTime'
    )
    foreach ($path in $paths) {
        $parsed = ConvertTo-UtcDateTime (Get-Path $Activity $path)
        if ($null -ne $parsed) { $dates.Add($parsed) }
    }
    if ($dates.Count) { @($dates | Sort-Object -Descending)[0] }
}
# ZTA 21774: a credential on a Microsoft first-party service principal lets whoever holds it authenticate as that Microsoft service in this tenant.
function Get-FirstPartyCredentialIssue {
    param([Parameter(Mandatory)]$ServicePrincipal)
    if ($MicrosoftTenantIds -notcontains [string](Get-PropertyValue $ServicePrincipal 'appOwnerOrganizationId')) { return $null }
    $now = (Get-Date).ToUniversalTime()
    $live = @(Get-WorkloadCredentials -Object $ServicePrincipal -Source 'service principal' | Where-Object { -not $_.End -or $_.End -ge $now })
    if (-not $live.Count) { return $null }
    $appId = [string](Get-PropertyValue $ServicePrincipal 'appId')
    $name = [string](Coalesce (Get-PropertyValue $ServicePrincipal 'displayName') $appId)
    $detail = "Microsoft first-party service principal has credentials added in this tenant ($(Format-CredentialCount $live)); whoever holds them can authenticate as this Microsoft service."
    Add-Finding -CheckId 'SP-FIRSTPARTY-CREDENTIAL' -Severity 'High' -Area 'Workload identities' -Object $name -Detail "$detail AppId: $appId." -Remediation 'Remove credentials that are not needed. Check with the service owner first: Exchange hybrid setups may have added a certificate to Office 365 Exchange Online.'
    $detail
}
# One 'Workload Identities' row; raises the SP-* findings. Microsoft first-party service principals only get SP-FIRSTPARTY-CREDENTIAL.
function Get-WorkloadIdentityRow {
    param(
        [Parameter(Mandatory)]$ServicePrincipal,
        $App,
        [object[]]$EntraRoles = @(),
        [string[]]$AzurePairs = @(),
        [string[]]$GraphPermissions = @(),
        [object[]]$AppOwners = @(),
        [object[]]$SpOwners = @(),
        $SignInData = $null
    )
    $now = (Get-Date).ToUniversalTime()
    $spId = [string](Get-PropertyValue $ServicePrincipal 'id')
    $appId = [string](Get-PropertyValue $ServicePrincipal 'appId')
    $name = [string](Coalesce (Get-PropertyValue $ServicePrincipal 'displayName') $appId $spId)
    $spType = [string](Get-PropertyValue $ServicePrincipal 'servicePrincipalType')
    $ownerOrg = [string](Get-PropertyValue $ServicePrincipal 'appOwnerOrganizationId')
    $creds = @(@(Get-WorkloadCredentials -Object $App -Source 'app') + @(Get-WorkloadCredentials -Object $ServicePrincipal -Source 'service principal'))
    $live = @($creds | Where-Object { -not $_.End -or $_.End -ge $now })
    $expired = @($creds | Where-Object { $_.End -and $_.End -lt $now })
    $AppOwners = @($AppOwners | Where-Object { $_ -and (Get-PropertyValue $_ 'id') })
    $SpOwners = @($SpOwners | Where-Object { $_ -and (Get-PropertyValue $_ 'id') })
    $appOwnerLabels = @($AppOwners | ForEach-Object { Get-OwnerLabel -Id ([string](Get-PropertyValue $_ 'id')) -Object $_ } | Sort-Object -Unique)
    $spOwnerLabels = @($SpOwners | ForEach-Object { Get-OwnerLabel -Id ([string](Get-PropertyValue $_ 'id')) -Object $_ } | Sort-Object -Unique)
    $lastSignIn = if ((Get-PropertyValue $SignInData 'Readable') -eq $true) { Get-PropertyValue $SignInData 'LastSignIn' } else { $null }
    $lastSignInDisplay = if ((Get-PropertyValue $SignInData 'Readable') -ne $true) { 'Unknown' } elseif ($lastSignIn) { $lastSignIn.ToString('yyyy-MM-dd') } else { 'Never' }
    $issues = [System.Collections.Generic.List[string]]::new()
    $add = {
        param(
            [string]$CheckId,
            [string]$Severity,
            [string]$Detail,
            [string]$Remediation
        )
        $null = $issues.Add($Detail)
        Add-Finding -CheckId $CheckId -Severity $Severity -Area 'Workload identities' -Object $name -Detail "$Detail AppId: $appId." -Remediation $Remediation
    }
    $firstPartyIssue = Get-FirstPartyCredentialIssue -ServicePrincipal $ServicePrincipal
    if ($firstPartyIssue) { $null = $issues.Add($firstPartyIssue) }
    if ($MicrosoftTenantIds -notcontains $ownerOrg) {
        $roles = @($EntraRoles | Where-Object { $_ -and $_.Tier -ne 'Tier3' })
        if ($roles.Count) {
            $severity = 'Medium'
            if (@($roles | Where-Object { $_.Tier -eq 'Tier0' -or ($_.Kind -eq 'active' -and $_.Window -eq 'permanent') }).Count) { $severity = 'High' }
            if (@($roles | Where-Object { $_.Tier -eq 'Tier0' -and $_.Kind -eq 'active' -and $_.Window -eq 'permanent' }).Count) { $severity = 'Critical' }
            $roleText = @($roles | ForEach-Object { "$($_.Role) ($($_.Tier), $($_.Kind), $($_.Window), $($_.Path))" } | Sort-Object -Unique) -join '; '
            & $add 'SP-ENTRA-ROLE' $severity "Service principal holds Tier 0-2 Entra roles: $roleText." 'Remove roles the app does not need. Where a role is needed, make the assignment time-bound (CIS 5.3.1) and protect the app, its owners and its credentials at the tier of the role.'
        }
        $tier0Pairs = @($AzurePairs | Where-Object { Test-AzureTier0Pair $_ })
        if ($tier0Pairs.Count) {
            & $add 'SP-AZURE-TIER0' 'High' "Service principal holds Azure Tier 0 access: $($tier0Pairs -join '; ')." 'Assign a narrower role at the resource groups or resources the workload needs.'
        }
        $graphTier0 = @($GraphPermissions | Where-Object { $GraphTier0Permissions -contains $_ } | Sort-Object -Unique)
        if ($graphTier0.Count) {
            & $add 'SP-GRAPH-TIER0' 'Critical' "Service principal has Graph application permissions with a direct path to Global Administrator: $($graphTier0 -join ', ')." 'Remove the permissions or replace them with narrower ones. While the app keeps them, protect it, its owners and its credentials as Tier 0.'
        }
        $graphIndirect = @($GraphPermissions | Where-Object { $GraphIndirectPermissions -contains $_ } | Sort-Object -Unique)
        $graphData = @($GraphPermissions | Where-Object { $GraphDataAccessPermissions -contains $_ } | Sort-Object -Unique)
        if ($graphIndirect.Count -or $graphData.Count) {
            $parts = @(
                if ($graphIndirect.Count) { "an indirect path to Global Administrator: $($graphIndirect -join ', ')" }
                if ($graphData.Count) { "access to all mail or files: $($graphData -join ', ')" }
            )
            & $add 'SP-GRAPH-HIGH-RISK' $(if ($graphIndirect.Count) { 'High' } else { 'Medium' }) "Service principal has high-risk Graph application permissions ($($parts -join '; '))." 'Remove permissions the app does not need. Scope mail and file access with RBAC for Applications in Exchange Online or Sites.Selected.'
        }
        $privileged = $issues.Count -gt 0
        if ($privileged -and (Get-PropertyValue $SignInData 'Readable') -eq $true) {
            $created = ConvertTo-UtcDateTime (Get-PropertyValue $ServicePrincipal 'createdDateTime')
            $inactivityStart = if ($lastSignIn) { $lastSignIn } else { $created }
            if ($inactivityStart -and $now.Subtract($inactivityStart).TotalDays -gt $InactiveDaysThreshold) {
                $lastSignInText = if ($lastSignIn) { "last signed in $lastSignInDisplay" } else { "has no recorded sign-in and was created $($created.ToString('yyyy-MM-dd'))" }
                & $add 'SP-PRIVILEGED-INACTIVE' 'Medium' "Privileged service principal $lastSignInText; no sign-in activity has been recorded for more than $InactiveDaysThreshold days." 'Remove access that is no longer used, disable the unused service principal, or confirm continued ownership and use. After remediation, verify that all remaining privileged assignments are required.'
            }
        }
        # Managed identity credentials are issued and rotated by Azure.
        if ($spType -ne 'ManagedIdentity') {
            $secrets = @($live | Where-Object { $_.Type -eq 'secret' })
            if ($privileged -and $secrets.Count) {
                & $add 'SP-PRIVILEGED-SECRET' 'High' "Privileged service principal authenticates with client secrets ($(Format-CredentialCount $secrets))." 'Replace the secrets with a certificate, a managed identity or workload identity federation, then remove them.'
            }
            $longLived = @($live | Where-Object { $null -ne $_.Days -and $_.Days -gt $CredentialMaxDays } | Sort-Object Days -Descending)
            if ($privileged -and $longLived.Count) {
                & $add 'SP-CREDENTIAL-LONG-LIVED' 'Medium' "Privileged service principal has $($longLived.Count) credential(s) valid for more than $CredentialMaxDays days (longest $($longLived[0].Days) days)." "Issue credentials valid for $CredentialMaxDays days or less, and enforce the limit with an app management policy."
            }
            if ($expired.Count) {
                & $add 'SP-CREDENTIAL-EXPIRED' 'Info' "Expired credentials remain ($(Format-CredentialCount $expired))." 'Remove expired credentials.'
            }
        }
        if ($privileged -and ($AppOwners.Count -or $SpOwners.Count)) {
            $notTier0 = @(@($AppOwners) + @($SpOwners) | Where-Object {
                    $ownerId = [string](Get-PropertyValue $_ 'id')
                    $user = if ($bulkUserLookup.ContainsKey($ownerId)) { $bulkUserLookup[$ownerId] } else { $null }
                    $isGuest = $user -and (([string](Get-PropertyValue $user 'userType')) -ieq 'Guest' -or ([string](Get-PropertyValue $user 'userPrincipalName')) -like '*#EXT#*')
                    $isGuest -or -not ($script:userRoleMap.ContainsKey($ownerId) -and (Get-HighestTier -RoleNames @($script:userRoleMap[$ownerId])) -eq 'Tier0')
                } | ForEach-Object { Get-OwnerLabel -Id ([string](Get-PropertyValue $_ 'id')) -Object $_ } | Sort-Object -Unique)
            $parts = @(
                if ($appOwnerLabels.Count) { "app owners: $($appOwnerLabels -join ', ')" }
                if ($spOwnerLabels.Count) { "service principal owners: $($spOwnerLabels -join ', ')" }
                if ($notTier0.Count) { "guest or not Tier 0: $($notTier0 -join ', ')" }
            )
            & $add 'SP-PRIVILEGED-OWNER' $(if ($notTier0.Count) { 'High' } else { 'Medium' }) "Privileged app has owners, who can add credentials and act as the app ($($parts -join '; '))." 'Remove the owners and manage the app through Tier 0 administrators.'
        }
    }
    $longest = @($live | Where-Object { $null -ne $_.Days } | Sort-Object Days -Descending | Select-Object -First 1)
    $next = @($live | Where-Object { $_.End } | Sort-Object End | Select-Object -First 1)
    [PSCustomObject]@{
        'Name'                                                   = $name
        'Object ID'                                              = $spId
        'AppId'                                                  = $appId
        'Type'                                                   = $spType
        'Publisher'                                              = $(if (-not $ownerOrg) { '' } elseif ($ownerOrg -eq $ReportTenantId) { 'This tenant' } elseif ($MicrosoftTenantIds -contains $ownerOrg) { 'Microsoft' } else { "Other tenant ($ownerOrg)" })
        'Entra roles - (tier, active or eligible, window, path)' = (@($EntraRoles | Where-Object { $_ } | ForEach-Object { "$($_.Role) ($($_.Tier), $($_.Kind), $($_.Window), $($_.Path))" } | Sort-Object -Unique) -join "`n")
        'Azure roles - (role @ scope [assignment])'              = (@($AzurePairs | Sort-Object -Unique) -join "`n")
        'Graph application permissions'                          = (@($GraphPermissions | Sort-Object -Unique) -join "`n")
        'Last sign-in'                                           = $lastSignInDisplay
        'Credentials - (not expired; app and service principal)' = (Format-CredentialCount $live)
        'Longest credential validity (days)'                     = $(if ($longest.Count) { $longest[0].Days } else { '' })
        'Next credential expiry'                                 = $(if ($next.Count) { $next[0].End.ToString('yyyy-MM-dd') } else { '' })
        'Expired credentials'                                    = $expired.Count
        'App owners'                                             = ($appOwnerLabels -join "`n")
        'Service principal owners'                               = ($spOwnerLabels -join "`n")
        'issues'                                                 = ($issues -join "`n`n")
    }
}
# === Phase 2C: workload identities (service principals with Entra roles, privileged Azure roles or listed Graph application permissions) ===
function Add-SpName {
    param($Principal)
    if ($Principal.Id -and $Principal.DisplayName) { $spNamesById[$Principal.Id] = $Principal.DisplayName }
    if ($Principal.AppId -and $Principal.DisplayName) { $spNamesByAppId[$Principal.AppId] = $Principal.DisplayName }
}
function Get-SpByKeys {
    param([string[]]$Keys, [ValidateSet('id','appId')][string]$Field, [string]$Properties)
    # Graph limits the number of expressions in an 'in' filter.
    for ($i = 0; $i -lt $Keys.Count; $i += 15) {
        $slice = $Keys[$i..([math]::Min($i + 15, $Keys.Count) - 1)]
        $filter = [uri]::EscapeDataString("$Field in ('$($slice -join "','")')")
        Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$filter=$filter&`$select=$Properties&`$top=100" -Activity "Service principals by $Field" -Quiet
    }
}
function Read-WorkloadInventory {
    param([Collections.Generic.HashSet[string]]$WorkloadIds)
    $properties = 'id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,createdDateTime,keyCredentials,passwordCredentials'
    $base = "https://graph.microsoft.com/v1.0/servicePrincipals?`$select=$properties&`$top=100"
    $bulk = $false
    if ($WorkloadIds.Count -ge 150) {
        $counts = Invoke-WithRetry -Description 'Service principal count' -Operation {
            Invoke-MgGraphRequest -Method GET -Uri 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id&$count=true&$top=1' -Headers @{ ConsistencyLevel = 'eventual' } -ErrorAction Stop
        }
        $total = [int]$counts['@odata.count']
        $bulk = $total -gt 0 -and [math]::Ceiling($WorkloadIds.Count / 15) -ge [math]::Ceiling($total / 100)
    }
    # First-party credentials are checked tenant-wide, not just on privileged workloads.
    $queries = if ($bulk) { $base } else {
        foreach ($orgId in $MicrosoftTenantIds) { "$base&`$filter=appOwnerOrganizationId eq $orgId&`$count=true" }
    }
    foreach ($query in $queries) {
        $headers = if ($bulk) { @{} } else { @{ ConsistencyLevel = 'eventual' } }
        Get-GraphCollection -Uri $query -Activity 'Workload credentials' -Stream -Headers $headers | ForEach-Object {
            if ($WorkloadIds.Contains($_.id) -or $MicrosoftTenantIds -contains $_['appOwnerOrganizationId']) {
                $spById[$_.id] = $_
            }
        }
    }
    if (-not $bulk) {
        $remaining = @($WorkloadIds | Where-Object { -not $spById.ContainsKey($_) })
        Get-SpByKeys -Keys $remaining -Field id -Properties $properties | ForEach-Object { $spById[$_.id] = $_ }
    }
    foreach ($sp in $spById.Values) { Add-SpName $sp }
}
function Read-CaSpNames {
    param([object[]]$Policies)
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $apps = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($p in $Policies) {
        foreach ($side in 'include','exclude') {
            foreach ($id in (Get-Path $p "conditions.applications.${side}Applications")) {
                if ($id -as [guid] -and -not $spNamesByAppId.ContainsKey($id)) { $null = $apps.Add($id) }
            }
            foreach ($id in (Get-Path $p "conditions.clientApplications.${side}ServicePrincipals")) {
                if ($id -as [guid] -and -not $spNamesById.ContainsKey($id)) { $null = $ids.Add($id) }
            }
        }
    }
    Get-SpByKeys @($ids) id 'id,appId,displayName' | ForEach-Object { Add-SpName $_ }
    Get-SpByKeys @($apps) appId 'id,appId,displayName' | ForEach-Object { Add-SpName $_ }
}
Start-AuditPhase '2C - Workload identities'
Write-Host "`nPhase 2C - Workload identities" -ForegroundColor Cyan
$workloadRows = [System.Collections.Generic.List[object]]::new()
$workloadError = ''
$spNamesById, $spNamesByAppId, $spById = @{}, @{}, @{}
try {
    $spEntraRoles = Get-WorkloadEntraRoles -Active $active -Eligible $eligible
    $graphSp = Invoke-WithRetry -Description 'Graph application roles' -Operation {
        Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals(appId='$GraphAppId')?`$select=id,appRoles"
    }
    $graphRoleById = @{}
    foreach ($appRole in @(Get-PropertyValue $graphSp 'appRoles')) {
        $graphRoleById[[string](Get-PropertyValue $appRole 'id')] = [string](Get-PropertyValue $appRole 'value')
    }
    $spGraphPermissions = @{}
    foreach ($grant in @(Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/$($graphSp.id)/appRoleAssignedTo?`$select=principalType,principalId,appRoleId" -Activity 'Graph application permissions')) {
        if (([string](Get-PropertyValue $grant 'principalType')) -ne 'ServicePrincipal') { continue }
        $permission = $graphRoleById[[string](Get-PropertyValue $grant 'appRoleId')]
        if ($permission) { Add-UniqueMapValue -Map $spGraphPermissions -Key ([string](Get-PropertyValue $grant 'principalId')) -Value $permission }
    }
    $listedPermissions = @($GraphTier0Permissions) + @($GraphIndirectPermissions) + @($GraphDataAccessPermissions)
    $workloadIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($spEntraRoles.Keys), [System.StringComparer]::OrdinalIgnoreCase)
    foreach ($spId in @($azureSpAccessMap.Keys)) {
        if ($azureSpAccessMap[$spId].Privileged.Count) { $null = $workloadIds.Add($spId) }
    }
    foreach ($spId in @($spGraphPermissions.Keys)) {
        if (@($spGraphPermissions[$spId] | Where-Object { $listedPermissions -contains $_ }).Count) { $null = $workloadIds.Add($spId) }
    }
    Read-WorkloadInventory $workloadIds
    $signInRequests = @(foreach ($spId in $workloadIds) {
            $sp = if ($spById.ContainsKey($spId)) { $spById[$spId] } else { $null }
            $appId = [string](Get-PropertyValue $sp 'appId')
            if ($sp -and $appId) {
                $filter = [uri]::EscapeDataString("appId eq '$appId'")
                [pscustomobject]@{ Key = $spId; Url = "/reports/servicePrincipalSignInActivities?`$filter=$filter" }
            }
        })
    $signInResponses = Get-GraphBatchResponseMap -RequestItems $signInRequests -ApiVersion 'beta' -Activity 'Service principal sign-in activity'
    $signInBySpId = @{}
    foreach ($request in $signInRequests) {
        $spId = [string]$request.Key
        if (-not $signInResponses.ContainsKey($spId)) {
            $signInBySpId[$spId] = [pscustomobject]@{ Readable = $false; LastSignIn = $null }
            continue
        }
        $response = $signInResponses[$spId]
        $status = [int](Get-PropertyValue $response 'status')
        if ($status -lt 200 -or $status -ge 300) {
            $signInBySpId[$spId] = [pscustomobject]@{ Readable = $false; LastSignIn = $null }
            continue
        }
        $activities = @(Get-PropertyValue (Get-PropertyValue $response 'body') 'value')
        $dates = @($activities | ForEach-Object { Get-ServicePrincipalLastSignIn $_ } | Where-Object { $_ } | Sort-Object -Descending)
        $signInBySpId[$spId] = [pscustomobject]@{ Readable = $true; LastSignIn = $(if ($dates.Count) { $dates[0] } else { $null }) }
    }
    # Owners of every listed service principal, and the app registration (credentials, owners) when the app belongs to this tenant.
    $workloadRequests = @(foreach ($spId in $workloadIds) {
            [pscustomobject]@{ Key = "spowners-$spId"; Url = "/servicePrincipals/$spId/owners?`$select=id,displayName,userPrincipalName" }
            $sp = if ($spById.ContainsKey($spId)) { $spById[$spId] } else { $null }
            if (-not $sp) { Write-CollectionFailure "Service principal $spId not returned; workload details incomplete." }
            if ($sp -and $sp['servicePrincipalType'] -ne 'ManagedIdentity' -and ([string](Get-PropertyValue $sp 'appOwnerOrganizationId')) -eq $ReportTenantId) {
                $appId = [string](Get-PropertyValue $sp 'appId')
                [pscustomobject]@{ Key = "app-$spId"; Url = "/applications(appId='$appId')?`$select=id,keyCredentials,passwordCredentials" }
                [pscustomobject]@{ Key = "appowners-$spId"; Url = "/applications(appId='$appId')/owners?`$select=id,displayName,userPrincipalName" }
            }
        })
    $workloadDetail = Get-GraphBatchResponseMap -RequestItems $workloadRequests -ApiVersion 'v1.0' -Activity 'Workload identity owners and apps'
    $detailBody = {
        param([string]$Key)
        if ($workloadDetail.ContainsKey($Key)) {
            $status = [int](Get-PropertyValue $workloadDetail[$Key] 'status')
            if ($status -ge 200 -and $status -lt 300) { Get-PropertyValue $workloadDetail[$Key] 'body' }
        }
    }
    foreach ($spId in $workloadIds) {
        $access = if ($azureSpAccessMap.ContainsKey($spId)) { $azureSpAccessMap[$spId] } else { $null }
        $rowArgs = @{
            ServicePrincipal = $(if ($spById.ContainsKey($spId)) { $spById[$spId] } else { @{ id = $spId } })
            App              = & $detailBody "app-$spId"
            EntraRoles       = @(if ($spEntraRoles.ContainsKey($spId)) { $spEntraRoles[$spId] })
            AzurePairs       = @(if ($access) {
                    Get-AzurePermanentPairs -Access $access | ForEach-Object { "$_ [permanent]" }
                    $access.Active | Sort-Object -Unique | ForEach-Object { "$_ [PIM active]" }
                    $access.Eligible | Sort-Object -Unique | ForEach-Object { "$_ [PIM eligible]" }
                })
            GraphPermissions = @(if ($spGraphPermissions.ContainsKey($spId)) { $spGraphPermissions[$spId] })
            AppOwners        = @(Get-PropertyValue (& $detailBody "appowners-$spId") 'value')
            SpOwners         = @(Get-PropertyValue (& $detailBody "spowners-$spId") 'value')
            SignInData       = $(if ($signInBySpId.ContainsKey($spId)) { $signInBySpId[$spId] } else { [pscustomobject]@{ Readable = $false; LastSignIn = $null } })
        }
        $null = $workloadRows.Add((Get-WorkloadIdentityRow @rowArgs))
    }
    foreach ($sp in @($spById.Values)) {
        if (-not $workloadIds.Contains([string](Get-PropertyValue $sp 'id'))) { $null = Get-FirstPartyCredentialIssue -ServicePrincipal $sp }
    }
    Write-Host "Workload identities with access: $($workloadRows.Count); service principals inspected for credentials: $($spById.Count)" -ForegroundColor Green
} catch {
    $workloadError = [string]$_.Exception.Message
    Write-CollectionFailure "Workload identity lookup failed: $workloadError"
}
$workloadDetail = $workloadRequests = $spById = $null
$workloadData = if ($workloadRows.Count) {
    @($workloadRows | Sort-Object Name)
} else {
    @([PSCustomObject]@{
            Notice = $(if ($workloadError) { "Workload identities could not be read - this sheet is INCOMPLETE, not empty. Error: $workloadError" } else { 'No service principal holds an Entra role, a privileged Azure role or a listed Graph application permission.' })
        })
}
# === Phase 3: per-user enrichment (display name, sign-in, licenses) ===
Start-AuditPhase '3 - User enrichment'
Write-Host "`nPhase 3 - User enrichment (base + license)" -ForegroundColor Cyan
$phase3Total = $allUserIds.Count
$phase3Index = 0
foreach ($uid in $allUserIds) {
    $phase3Index++
    $script:userEnrichmentCache[$uid] = @{
        OnPremSync     = $false
        DisplayName    = $null
        UPN            = $null
        UserType       = $null
        Company        = $null
        AccountEnabled = $null
        LastSignIn     = $null
        Licenses       = ''
        EntraP2Enabled = $false
        MailboxPlans   = ''
        LicensePlansReadable = $false
        ManagerEmail   = $null
    }
    $bu = if ($bulkUserLookup.ContainsKey($uid)) { $bulkUserLookup[$uid] } else { $null }
    if (-not $bu) {
        Write-CollectionFailure "User $uid not found in bulk user data."
        continue
    }
    $rec = $script:userEnrichmentCache[$uid]
    $rec.OnPremSync = (Get-PropertyValue $bu 'onPremisesSyncEnabled') -eq $true
    $rec.DisplayName = Get-PropertyValue $bu 'displayName'
    $rec.UPN = Get-PropertyValue $bu 'userPrincipalName'
    $rec.UserType = Get-PropertyValue $bu 'userType'
    $rec.Company = Get-PropertyValue $bu 'companyName'
    $rec.AccountEnabled = Get-PropertyValue $bu 'accountEnabled'
    $sia = Get-PropertyValue $bu 'signInActivity'
    $rec.LastSignIn = if ($sia) {
        $lsRaw = Get-PropertyValue $sia 'lastSuccessfulSignInDateTime'
        if (-not $lsRaw) { $lsRaw = Get-PropertyValue $sia 'lastSignInDateTime' }
        if ($lsRaw) {
            try { [datetime]$lsRaw } catch { $null }
        } else { $null }
    } else { $null }
    $skus = [System.Collections.Generic.List[string]]::new()
    foreach ($l in @((Get-PropertyValue $bu 'assignedLicenses'))) {
        if (-not $l) { continue }
        $sid = [string](Get-PropertyValue $l 'skuId')
        if (-not $sid) { continue }
        $lbl = if ($skuNameMap.ContainsKey($sid)) { $skuNameMap[$sid] } else { $sid }
        if (-not $skus.Contains($lbl)) { $null = $skus.Add($lbl) }
    }
    if (Test-PropertyPresent $bu 'assignedPlans') {
        $rec.LicensePlansReadable = $true
        $enabledAssignedPlans = @(Get-PropertyValue $bu 'assignedPlans' | Where-Object {
                (Get-PropertyValue $_ 'capabilityStatus') -ieq 'Enabled'
            })
        $rec.EntraP2Enabled = @($enabledAssignedPlans | Where-Object {
                (Get-PropertyValue $_ 'servicePlanId') -ieq $EntraP2ServicePlanId
            }).Count -gt 0
        $mailboxPlans = [System.Collections.Generic.List[string]]::new()
        foreach ($assignedPlan in $enabledAssignedPlans) {
            $planId = [string](Get-PropertyValue $assignedPlan 'servicePlanId')
            $planName = [string]$MailboxServicePlanNames[$planId]
            if ($planName -and -not $mailboxPlans.Contains($planName)) { $null = $mailboxPlans.Add($planName) }
        }
        $rec.MailboxPlans = ($mailboxPlans | Sort-Object) -join '; '
    } else {
        Write-CollectionFailure "User $uid did not return assignedPlans in the bulk user inventory; licence checks are incomplete for this account."
    }
    $rec.Licenses = ($skus | Sort-Object) -join ', '
    if ($phase3Index -eq 1 -or $phase3Index % 100 -eq 0 -or $phase3Index -eq $phase3Total) {
        Write-Host "  Enrichment progress: $phase3Index/$phase3Total" -ForegroundColor DarkGray
    }
}
$syncedCount = @($script:userEnrichmentCache.Values | Where-Object { $_.OnPremSync -eq $true }).Count
$cloudNativeCount = @($script:userEnrichmentCache.Values | Where-Object { $_.OnPremSync -eq $false }).Count
Write-Host "On-prem synced: $syncedCount; cloud-native: $cloudNativeCount" -ForegroundColor Green
# === Phase 3D: manager email batch lookup ===
Start-AuditPhase '3D - Managers'
Write-Host "`nPhase 3D - Manager email enrichment (batch)" -ForegroundColor Cyan
for ($i = 0; $i -lt $allUserIds.Count; $i += $BatchSize) {
    $ids = $allUserIds[$i..([math]::Min($i + $BatchSize, $allUserIds.Count) - 1)]
    $managerReqs = @(foreach ($uid in $ids) {
            @{ Key = $uid; Url = "/users/$uid/manager?`$select=userPrincipalName,mail" }
        })
    $managerResps = Get-GraphBatchResponseMap -RequestItems $managerReqs -ApiVersion 'v1.0' -Activity 'Manager lookup' -AllowNotFound
    foreach ($uid in $ids) {
        $r = $managerResps[$uid]
        if ($r -and $r.status -eq 200) {
            $script:userEnrichmentCache[$uid].ManagerEmail = [string](Coalesce $r.body['userPrincipalName'] $r.body['mail'])
        }
    }
    Write-Progress -Id 40 -Activity 'Manager lookup' -PercentComplete (100 * $i / $allUserIds.Count)
}
Write-Progress -Id 40 -Activity 'Manager lookup' -Completed
Write-Host 'Manager enrichment complete.' -ForegroundColor Green
# === Phase 3E: non-PIM group memberships per user ===
Start-AuditPhase '3E - Other memberships'
Write-Host "`nPhase 3E - Other group membership (batch)" -ForegroundColor Cyan
$pimGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($g in $script:roleAssignmentGroupMap.Keys) { $null = $pimGroupIds.Add($g) }
$breakGlassGroups = @{}
for ($i = 0; $i -lt $allUserIds.Count; $i += $BatchSize) {
    $ids = $allUserIds[$i..([math]::Min($i + $BatchSize, $allUserIds.Count) - 1)]
    $ogReqs = @(foreach ($uid in $ids) {
            @{ Key = $uid; Url = "/users/$uid/transitiveMemberOf/microsoft.graph.group?`$select=id,displayName,groupTypes&`$top=999&`$count=true" }
        })
    $ogResps = Get-GraphBatchResponseMap -RequestItems $ogReqs -ApiVersion 'v1.0' -Activity 'Other groups lookup'
    foreach ($uid in $ids) {
        $r = $ogResps[$uid]
        if (-not $r -or $r.status -ne 200) { continue }
        $labels = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Add-OtherGroupLabels -Groups $r.body.value -Labels $labels -ExcludeGroupIds $pimGroupIds
        $script:userOtherGroupsMap[$uid] = $labels
        if ($script:breakGlassIds.Contains($uid)) {
            $breakGlassGroups[$uid] = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($memberOf in $r.body.value) { $null = $breakGlassGroups[$uid].Add($memberOf.id) }
        }
    }
    Write-Progress -Id 41 -Activity 'Other group lookup' -PercentComplete (100 * $i / $allUserIds.Count)
}
Write-Progress -Id 41 -Activity 'Other group lookup' -Completed
$ogResps = $null
Write-Host 'Other group enrichment complete.' -ForegroundColor Green
# === Phase 3F: Conditional Access exclusion mapping (active policies; direct + transitive group exclusions) ===
Start-AuditPhase '3F - CA exclusions'
Write-Host "`nPhase 3F - Conditional Access exclusion mapping" -ForegroundColor Cyan
$activeCa = @()
$caPolicies = @()
try {
    $reportUserIdSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($uid in $allUserIds) { $null = $reportUserIdSet.Add($uid) }
    foreach ($uid in $script:breakGlassIds) { $null = $reportUserIdSet.Add($uid) }
    try {
        $caPolicies = @(Get-GraphCollection -Uri 'https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$expand=*&$top=999' -Activity 'CA policies')
    } catch {
        Write-CollectionFailure "Expanded CA policies unavailable, using v1.0 policies: $($_.Exception.Message)"
        $caPolicies = @(Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies' -Activity 'CA policies')
    }
    $activeCa = @($caPolicies | Where-Object { [string](Get-PropertyValue $_ 'state') -ieq 'enabled' })
    Write-Host "Active CA policies: $($activeCa.Count) of $($caPolicies.Count)" -ForegroundColor Green
    $excludedGroupPolicyMap = @{}
    foreach ($pol in $activeCa) {
        $pname = [string](Get-PropertyValue $pol 'displayName')
        if (-not $pname) { $pname = [string](Get-PropertyValue $pol 'id') }
        $users = Get-NestedProp $pol 'conditions' 'users'
        if (-not $users) { continue }
        foreach ($euid in @(Get-PropertyValue $users 'excludeUsers')) {
            $euid = [string]$euid
            if ($euid -and $reportUserIdSet.Contains($euid)) {
                Add-UniqueMapValue -Map $script:userCaExclusionMap -Key $euid -Value $pname
            }
        }
        foreach ($egid in @(Get-PropertyValue $users 'excludeGroups')) {
            $egid = [string]$egid
            if ($egid) { Add-UniqueMapValue -Map $excludedGroupPolicyMap -Key $egid -Value $pname }
        }
    }
    Write-Host "Excluded groups to enumerate: $($excludedGroupPolicyMap.Count)" -ForegroundColor Green
    Read-GroupMembers -GroupIds @($excludedGroupPolicyMap.Keys)
    foreach ($egid in $excludedGroupPolicyMap.Keys) {
        $polNames = @($excludedGroupPolicyMap[$egid])
        foreach ($mid in $script:groupMemberUserMap[$egid]) {
            if (-not $reportUserIdSet.Contains($mid)) { continue }
            foreach ($pn in $polNames) {
                Add-UniqueMapValue -Map $script:userCaExclusionMap -Key $mid -Value $pn
            }
        }
    }
    Write-Host "Report users excluded from at least one active CA policy: $($script:userCaExclusionMap.Count)" -ForegroundColor Green
} catch { Write-CollectionFailure "CA exclusion mapping failed: $($_.Exception.Message)" }
# Break-glass lock-out: enabled CA policies that target the account (all users, the user, a group or a role it holds) without excluding it.
foreach ($bgUpn in @($breakGlassIdByUpn.Keys)) {
    $bgId = $breakGlassIdByUpn[$bgUpn]
    $bgGroupIds = $breakGlassGroups[$bgId]
    if ($null -eq $bgGroupIds) {
        $bgGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        try {
            foreach ($g in @(Get-GraphCollection -Uri "https://graph.microsoft.com/v1.0/users/$bgId/transitiveMemberOf/microsoft.graph.group?`$select=id&`$count=true&`$top=999" -Activity "Break-glass groups $bgUpn" -Headers @{ ConsistencyLevel = 'eventual' })) {
                $null = $bgGroupIds.Add([string](Get-PropertyValue $g 'id'))
            }
        } catch {
            Write-CollectionFailure "Break-glass group lookup failed for ${bgUpn}: $($_.Exception.Message)"
        }
    }
    $bgRoleIds = @(if ($script:userRoleMap.ContainsKey($bgId)) {
            $script:userRoleMap[$bgId] | ForEach-Object { $roleTemplateIdByName[$_] } | Where-Object { $_ }
        })
    $bgExcludedBy = @(if ($script:userCaExclusionMap.ContainsKey($bgId)) { $script:userCaExclusionMap[$bgId] })
    $applying = @(foreach ($pol in $activeCa) {
            $users = Get-NestedProp $pol 'conditions' 'users'
            if (-not $users) { continue }
            $pname = [string](Coalesce (Get-PropertyValue $pol 'displayName') (Get-PropertyValue $pol 'id'))
            $includeUsers = @(Get-PropertyValue $users 'includeUsers')
            $targets = $includeUsers -contains 'All' -or $includeUsers -contains $bgId -or
            @(Get-PropertyValue $users 'includeGroups' | Where-Object { $bgGroupIds.Contains([string]$_) }).Count -or
            @(Get-PropertyValue $users 'includeRoles' | Where-Object { $bgRoleIds -contains $_ }).Count
            $roleExcluded = @(Get-PropertyValue $users 'excludeRoles' | Where-Object { $bgRoleIds -contains $_ }).Count
            if ($targets -and -not $roleExcluded -and $bgExcludedBy -notcontains $pname) { $pname }
        })
    if ($applying.Count) {
        Add-Finding -CheckId 'ADMIN-BREAKGLASS-NOT-EXCLUDED' -Severity 'Medium' -Area 'Break-glass accounts' -Object $bgUpn -Detail "Enabled Conditional Access policies apply to this break-glass account without excluding it: $(($applying | Sort-Object) -join '; ')." -Remediation 'Exclude the account from these policies, or confirm each one only requires a phishing-resistant method the account has registered; alert on its sign-ins.'
    }
    $bgUser = $bulkUserLookup[$bgId]
    $bgGaGroups = @($script:groupActiveRoleMap.Keys | Where-Object {
            $script:groupActiveRoleMap[$_].Contains('Global Administrator') -and $script:groupMemberUserMap.ContainsKey($_) -and $script:groupMemberUserMap[$_].Contains($bgId)
        })
    $bgDirectGa = @(if ($script:directActiveAssignments.ContainsKey($bgId)) {
            $script:directActiveAssignments[$bgId] | Where-Object { $_.RoleName -eq 'Global Administrator' }
        })
    $bgProblems = @(
        if ((Get-PropertyValue $bgUser 'onPremisesSyncEnabled') -eq $true) { 'synced from on-premises' }
        if (@(Get-PropertyValue $bgUser 'assignedLicenses' | Where-Object { $_ }).Count) { 'licensed' }
        if (-not ($bgDirectGa.Count + $bgGaGroups.Count)) { 'not an active Global Administrator' }
        if ([string](Get-PropertyValue $bgUser 'userPrincipalName') -notmatch '\.onmicrosoft\.com$') { 'UPN is not on an *.onmicrosoft.com domain' }
    )
    if ($bgProblems.Count) {
        Add-Finding -CheckId 'ADMIN-BREAKGLASS-CONFIG' -Severity 'Medium' -Area 'Break-glass accounts' -Object $bgUpn -Detail "Emergency-access account does not meet CIS 1.1.2: $($bgProblems -join '; ')." -Remediation 'Use a cloud-only, unlicensed account on the *.onmicrosoft.com domain with an active Global Administrator assignment.'
    }
}
# === Phase 3G: registered authentication methods of privileged accounts ===
Start-AuditPhase '3G - Account worksheets'
Write-Host "`nPhase 3G - Authentication methods of privileged accounts" -ForegroundColor Cyan
$authMethods = [PSCustomObject]@{ Map = @{}; Denied = $false; Status = 'not checked' }
try {
    $privilegedIds = @($allUserIds | Where-Object { $script:userRoleMap.ContainsKey($_) -or $script:azurePrivilegedUserIds.Contains($_) })
    $authMethods = Get-AuthMethodsMap -UserIds $privilegedIds
    Write-Host "Authentication methods: $($authMethods.Status)" -ForegroundColor Green
} catch {
    $authMethods.Status = "not readable: $($_.Exception.Message)"
    Write-Warning "Authentication methods lookup failed: $($_.Exception.Message)"
}
$totalUserHits = [int](($groupTargets | ForEach-Object { if ($script:groupMemberUserMap.ContainsKey($_.GroupId)) { $script:groupMemberUserMap[$_.GroupId].Count } } | Measure-Object -Sum).Sum ?? 0)
$totalSignInMisses = @($script:userEnrichmentCache.Values | Where-Object {
        [string]::IsNullOrWhiteSpace([string]$_.LastSignIn)
    }).Count
# --- Build unified issue rows (active + inactive source) ---
$issues = [System.Collections.Generic.List[object]]::new()
foreach ($uid in $allUserIds) {
    $rec = $script:userEnrichmentCache[$uid]
    $userAcct = if ($rec.UPN) { $rec.UPN } else { $uid }
    $upn = [string]$rec.UPN
    $groupCols = Get-UserGroupColumns -UserId $uid
    $bp2 = [System.Collections.Generic.List[string]]::new()
    if ($script:directActiveAssignments.ContainsKey($uid)) {
        foreach ($a in $script:directActiveAssignments[$uid]) {
            if (Test-ShouldIncludeBp2Finding -RoleName $a.RoleName -UserPrincipalName $upn -UserId $uid) {
                $null = $bp2.Add((Get-DirectActiveMessage -Upn $upn -RoleName $a.RoleName -Assignment $a.Assignment))
            }
        }
    }
    if ($script:userAzureIssueMap.ContainsKey($uid)) {
        foreach ($m in $script:userAzureIssueMap[$uid]) { $null = $bp2.Add($m) }
    }
    $userRoles = @(if ($script:userRoleMap.ContainsKey($uid)) { $script:userRoleMap[$uid] } else { @() })
    $azureAccess = @(if ($script:userAzureAccessMap.ContainsKey($uid)) {
            $script:userAzureAccessMap[$uid] | Sort-Object
        } else { @() })
    $hasPrivilege = $userRoles.Length -gt 0 -or $script:azurePrivilegedUserIds.Contains($uid)
    $tier = if ($userRoles.Length) { Get-HighestTier -RoleNames $userRoles } elseif ($hasPrivilege) { 'Azure only' } else { 'Tier3' }
    $otherStr = if ($script:userOtherGroupsMap.ContainsKey($uid) -and $script:userOtherGroupsMap[$uid].Count) {
        ($script:userOtherGroupsMap[$uid] | Sort-Object) -join "`n"
    } else { '' }
    $isGuest = [string]$rec.UserType -ieq 'Guest' -or $userAcct -like '*#EXT#*'
    $methods = $null
    if ($authMethods.Map.ContainsKey($uid)) { $methods = $authMethods.Map[$uid] }
    $phishingResistant = Get-PhishingResistantStatus -Methods $methods -IsGuest $isGuest -Denied $authMethods.Denied
    $null = $issues.Add([PSCustomObject]@{
            DisplayName           = $rec.DisplayName
            UserAccount           = $userAcct
            $ColCompany           = $rec.Company
            $ColManagerEmail      = $rec.ManagerEmail
            $ColHighestTier       = $tier
            $ColOnPremSync        = $rec.OnPremSync
            $ColAccountEnabled    = $rec.AccountEnabled
            $ColLastSignIn        = $rec.LastSignIn
            $ColLicenseAssigned   = $rec.Licenses
            $ColGroups            = $groupCols.Role
            $ColPrefixGroups      = $groupCols.Prefix
            $ColAzureRoles        = ($azureAccess -join "`n")
            $ColAzureTier         = Get-AzureTier -Pairs $azureAccess
            $ColOtherGroups       = $otherStr
            $ColDirectAssign      = ($bp2 -join "`n`n")
            $ColExcludedCa        = Get-UserCaExclusions -UserId $uid
            $ColMethods           = $(if ($null -ne $methods) { $methods -join ', ' } else { '' })
            $ColPhishingResistant = $phishingResistant
            HasPrivilegedAccess   = $hasPrivilege
        })
    if (-not $hasPrivilege) { continue }
    $isBreakGlass = $script:breakGlassIds.Contains($uid)
    $isServiceAccount = $ServiceAccountPrefix -and $upn.StartsWith($ServiceAccountPrefix, [System.StringComparison]::OrdinalIgnoreCase)
    if ($isGuest) {
        Add-Finding -CheckId 'ADMIN-GUEST' -Severity $(if ($tier -eq 'Tier0') { 'High' } else { 'Medium' }) -Area 'Admin accounts' -Object $userAcct -Detail "Guest or external account holds privileged access ($tier)." -Remediation 'Give administrators a member account in this tenant, or remove the privileged access.'
    }
    $caExcluded = Get-UserCaExclusions -UserId $uid
    if ($caExcluded -and -not $isBreakGlass) {
        Add-Finding -CheckId 'ADMIN-CA-EXCLUDED' -Severity 'High' -Area 'Admin accounts' -Object $userAcct -Detail "Privileged account ($tier) is excluded from enabled Conditional Access policies: $($caExcluded -replace "`n", '; ')." -Remediation 'Remove the exclusion. If this is an emergency-access account, pass it in -BreakGlassUpn.'
    }
    if ($rec.LicensePlansReadable -and -not $rec.EntraP2Enabled -and -not $isServiceAccount -and -not $isBreakGlass -and -not $isGuest) {
        Add-Finding -CheckId 'ADMIN-NO-ENTRA-P2' -Severity 'Medium' -Area 'Admin accounts' -Object $userAcct -Detail "Privileged account ($tier) has no enabled Microsoft Entra ID P2 service plan, so risk-based Conditional Access cannot cover the account under Entra P2. Assigned licences: $(if ($rec.Licenses) { $rec.Licenses } else { 'none' })." -Remediation 'Assign an Entra ID P2-equivalent licence that enables the AAD_PREMIUM_P2 service plan, directly or through a bundle, and confirm the account is included in risk-based Conditional Access policies.'
    }
    if ($rec.MailboxPlans -and -not $isServiceAccount) {
        $eligibleOnly = -not (Test-UserHasStandingAccess -UserId $uid)
        Add-Finding -CheckId 'ADMIN-LICENSED' -Severity $(if ($eligibleOnly) { 'Info' } else { 'Low' }) -Area 'Admin accounts' -Object $userAcct -Detail "Privileged account ($tier) has enabled Exchange service plans that provide a mailbox: $($rec.MailboxPlans).$(if ($eligibleOnly) { ' All of its privileged access is PIM-eligible, so this is informational while activation remains controlled.' })" -Remediation 'Disable the Exchange mailbox service plan on the privileged account. Keep Entra ID P2, but assign mailbox and productivity licences to a separate everyday account.'
    }
    if ($rec.OnPremSync -eq $true -and $userRoles.Length) {
        Add-Finding -CheckId 'ADMIN-SYNCED' -Severity $(if ($tier -eq 'Tier0') { 'High' } else { 'Medium' }) -Area 'Admin accounts' -Object $userAcct -Detail "On-premises synced account holds Entra roles ($tier), so an on-premises compromise reaches them." -Remediation 'Use a cloud-only account for Entra roles.'
    }
    if ($script:noMfaUserIds.Contains($uid) -and -not $isBreakGlass) {
        Add-Finding -CheckId 'ADMIN-NO-MFA' -Severity 'High' -Area 'Admin accounts' -Object $userAcct -Detail "Privileged account ($tier) is not MFA capable." -Remediation 'Register MFA, preferably phishing-resistant, before the account keeps privileged access.'
    } elseif ($phishingResistant -eq 'No' -and -not $isServiceAccount -and $rec.AccountEnabled -ne $false) {
        $isAzureTier0 = (Get-AzureTier -Pairs $azureAccess) -eq 'Azure Tier 0'
        Add-Finding -CheckId 'ADMIN-NO-PHISHING-RESISTANT' -Severity $(if ($tier -eq 'Tier0' -or $isAzureTier0) { 'High' } else { 'Medium' }) -Area 'Admin accounts' -Object $userAcct -Detail "Privileged account ($tier$(if ($isAzureTier0) { ', Azure Tier 0' })) has no phishing-resistant method registered (passkey, FIDO2 security key or Windows Hello for Business). Registered: $(if (@($methods).Count) { $methods -join ', ' } else { 'none' })." -Remediation 'Register a passkey (FIDO2 security key or Microsoft Authenticator) or Windows Hello for Business, then require phishing-resistant authentication for the account.'
    }
    if ($rec.AccountEnabled -eq $false) {
        Add-Finding -CheckId 'ADMIN-DISABLED' -Severity 'Medium' -Area 'Admin accounts' -Object $userAcct -Detail "Disabled account still holds privileged access ($tier)." -Remediation 'Remove role assignments, group memberships and Azure access from disabled accounts.'
    } elseif (-not $isBreakGlass -and -not (Test-RecentSignIn -LastSignIn ([string]$rec.LastSignIn))) {
        Add-Finding -CheckId 'ADMIN-INACTIVE' -Severity 'Medium' -Area 'Admin accounts' -Object $userAcct -Detail "No successful sign-in in $InactiveDaysThreshold days but still holds privileged access ($tier)." -Remediation 'Remove privileged access that is not being used.'
    }
}
$issues = @($issues | Sort-Object {
        if ($_.$ColHighestTier -like 'Tier*') { $_.$ColHighestTier } else { 'Tier9' }
    }, UserAccount)
$activeRows = @($issues | Where-Object {
        $_.HasPrivilegedAccess -and (Test-RecentSignIn -AccountEnabled $_.$ColAccountEnabled -LastSignIn ([string]$_.$ColLastSignIn) -RequireEnabled)
    })
$inactiveRows = @($issues | Where-Object {
        $_.HasPrivilegedAccess -and -not (Test-RecentSignIn -AccountEnabled $_.$ColAccountEnabled -LastSignIn ([string]$_.$ColLastSignIn) -RequireEnabled)
    })
$tier0ReductionRows = Build-Tier0RoleReductionRows -Roles $roles -ActiveByRoleId $activeByRole -EligibleByRoleId $eligibleByRole -RoleReportRows $report
# Global Administrator count by any path (CIS 1.1.3: 2 to 4; ZTA 21812: up to 8; CISA MS.AAD.7.1: 2 to 8).
$gaCounts = [ordered]@{ Active = 'Unknown'; Eligible = 'Unknown'; Distinct = 'Unknown'; Share = 'Unknown' }
$gaRole = @($roles | Where-Object { [string]$_.DisplayName -eq 'Global Administrator' }) | Select-Object -First 1
if ($gaRole) {
    $gaHolders = Get-RoleHolderIds -RoleId ([string]$gaRole.Id) -ActiveByRoleId $activeByRole -EligibleByRoleId $eligibleByRole
    $gaAll = [System.Collections.Generic.HashSet[string]]::new([string[]]@(@($gaHolders.Active) + @($gaHolders.Eligible)), [System.StringComparer]::OrdinalIgnoreCase)
    $tier01Count = @($issues | Where-Object { $_.HasPrivilegedAccess -and $_.$ColHighestTier -in 'Tier0', 'Tier1' }).Count
    $gaCounts.Active = $gaHolders.Active.Count
    $gaCounts.Eligible = $gaHolders.Eligible.Count
    $gaCounts.Distinct = $gaAll.Count
    $gaCounts.Share = if ($tier01Count) { "$($gaAll.Count) of $tier01Count Tier 0-1 users ($([Math]::Round(100 * $gaAll.Count / $tier01Count))%)" } else { 'n/a (no Tier 0-1 users)' }
    if ($gaAll.Count -lt 2 -or $gaAll.Count -gt 4) {
        $gaNames = @($gaAll | ForEach-Object { Get-UserReportLabel -UserId $_ } | Sort-Object)
        Add-Finding -CheckId 'ENTRA-GA-COUNT' -Severity 'Medium' -Area 'Entra roles' -Object 'Global Administrator' -Detail "$($gaAll.Count) user(s) hold Global Administrator (active $($gaHolders.Active.Count), eligible $($gaHolders.Eligible.Count)); CIS 1.1.3 expects 2 to 4: $(if ($gaNames.Count) { $gaNames -join ', ' } else { 'none' })." -Remediation 'Keep two to four Global Administrators, including the break-glass accounts; give other administrators less privileged roles.'
    }
}
# --- Build "Entra Groups" sheet: every group holding an Entra role (active or eligible) PLUS every -NamingPrefix group, with PIM-for-Groups configuration and membership ---
Write-Host "`nBuilding Entra Groups sheet data..." -ForegroundColor Cyan
Start-AuditPhase 'Group worksheets'
$pimGroupRows = [System.Collections.Generic.List[object]]::new()
$pimGroupGids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($gid in $script:groupActiveRoleMap.Keys) { $null = $pimGroupGids.Add([string]$gid) }
foreach ($gid in $script:groupEligibleRoleMap.Keys) { $null = $pimGroupGids.Add([string]$gid) }
foreach ($gid in $script:prefixDiscoveredGroups) {
    $null = $pimGroupGids.Add([string]$gid)
}  # -NamingPrefix groups belong on this sheet even when they hold no Entra role yet
$reportGroups = [Collections.Generic.HashSet[string]]::new($pimGroupGids, [StringComparer]::OrdinalIgnoreCase)
foreach ($gid in $azureGroupAccessMap.Keys) {
    if (Get-GroupMemberUpns $gid) { $null = $reportGroups.Add($gid) }
}
Read-GroupReportData @($reportGroups)
$unusedRoleAssignable = @{}
# CA include/exclude groups are made role-assignable on purpose, so only privileged admins can change who a policy applies to.
$caGroupIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($pol in $caPolicies) {
    $users = Get-NestedProp $pol 'conditions' 'users'
    foreach ($x in @(@(Get-PropertyValue $users 'includeGroups') + @(Get-PropertyValue $users 'excludeGroups'))) {
        if ($x) { $null = $caGroupIds.Add([string]$x) }
    }
}
$caGroupPolicyMap = @{}
foreach ($pol in @($caPolicies | Where-Object { (Get-PropertyValue $_ 'state') -in 'enabled', 'enabledForReportingButNotEnforced' })) {
    $policyId = [string](Get-PropertyValue $pol 'id')
    $policyName = [string](Coalesce (Get-PropertyValue $pol 'displayName') $policyId)
    $users = Get-NestedProp $pol 'conditions' 'users'
    foreach ($gid in @(Get-PropertyValue $users 'includeGroups')) {
        if ($gid) { Add-UniqueMapValue -Map $caGroupPolicyMap -Key ([string]$gid) -Value "$policyName (include)" }
    }
    foreach ($gid in @(Get-PropertyValue $users 'excludeGroups')) {
        if ($gid) { Add-UniqueMapValue -Map $caGroupPolicyMap -Key ([string]$gid) -Value "$policyName (exclude)" }
    }
}
$tier0GroupReasons = @{}
foreach ($map in @($script:groupActiveRoleMap, $script:groupEligibleRoleMap)) {
    foreach ($gid in @($map.Keys)) {
        foreach ($role in @($map[$gid] | Where-Object { (Get-Risk $_) -eq 'Tier0' })) {
            Add-UniqueMapValue -Map $tier0GroupReasons -Key ([string]$gid) -Value "Entra role: $role"
        }
    }
}
foreach ($gid in @($azureGroupAccessMap.Keys)) {
    $access = $azureGroupAccessMap[$gid]
    $azurePairs = @(@(Get-AzurePermanentPairs -Access $access) + @($access.Active) + @($access.Eligible) | Sort-Object -Unique)
    foreach ($pair in @($azurePairs | Where-Object { Test-AzureTier0Pair $_ })) {
        Add-UniqueMapValue -Map $tier0GroupReasons -Key ([string]$gid) -Value "Azure role: $pair"
    }
}
$tier0GroupIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($tier0GroupReasons.Keys), [System.StringComparer]::OrdinalIgnoreCase)
$tier0EligibleGroupParents = @{}
foreach ($gid in $tier0GroupIds) {
    foreach ($eligibleGroupId in @(Get-PropertyValue $script:groupPimEligibleGroupMap $gid)) {
        if ($eligibleGroupId) { Add-UniqueMapValue -Map $tier0EligibleGroupParents -Key ([string]$eligibleGroupId) -Value ([string]$gid) }
    }
}
$protectionGroupIds = [System.Collections.Generic.HashSet[string]]::new([string[]]@($caGroupPolicyMap.Keys), [System.StringComparer]::OrdinalIgnoreCase)
foreach ($gid in $tier0GroupIds) { $null = $protectionGroupIds.Add($gid) }
foreach ($gid in @($tier0EligibleGroupParents.Keys)) { $null = $protectionGroupIds.Add($gid) }
Read-GroupProtectionData -GroupIds @($protectionGroupIds)
foreach ($gid in @($caGroupPolicyMap.Keys | Sort-Object)) {
    if ((Get-GroupProtectionStatus -GroupId $gid) -ne 'Unprotected') { continue }
    $groupName = (Get-GroupDetail -GroupId $gid).Name
    $policyRefs = @($caGroupPolicyMap[$gid] | Sort-Object -Unique)
    Add-Finding -CheckId 'GROUP-CA-NOT-PROTECTED' -Severity 'High' -Area 'Conditional Access groups' -Object $groupName -Detail "Conditional Access group is neither role-assignable nor management-restricted. Referenced by: $($policyRefs -join '; ')." -Remediation 'Use a role-assignable group, or place a security group in a restricted management administrative unit, then update the Conditional Access references if its object ID changes.'
}
$tier0ProtectionReasons = @{}
foreach ($gid in @($tier0GroupReasons.Keys)) {
    foreach ($reason in @($tier0GroupReasons[$gid])) {
        Add-UniqueMapValue -Map $tier0ProtectionReasons -Key $gid -Value "Grants Tier 0 access through $reason"
    }
}
foreach ($gid in @($tier0EligibleGroupParents.Keys | Sort-Object)) {
    $parents = @($tier0EligibleGroupParents[$gid] | ForEach-Object { (Get-GroupDetail -GroupId $_).Name } | Sort-Object -Unique)
    Add-UniqueMapValue -Map $tier0ProtectionReasons -Key $gid -Value "PIM-eligible membership in Tier 0 group(s): $($parents -join ', ')"
}
foreach ($gid in @($tier0ProtectionReasons.Keys | Sort-Object)) {
    if ((Get-GroupProtectionStatus -GroupId $gid) -ne 'Unprotected') { continue }
    $groupName = (Get-GroupDetail -GroupId $gid).Name
    $reasons = @($tier0ProtectionReasons[$gid] | Sort-Object -Unique)
    Add-Finding -CheckId 'GROUP-TIER0-NOT-PROTECTED' -Severity 'High' -Area 'Tier 0 groups' -Object $groupName -Detail "Group is neither role-assignable nor management-restricted. Tier 0 access path(s): $($reasons -join '; ')." -Remediation 'Use a role-assignable group, or place a security group in a restricted management administrative unit, then update every role assignment or PIM-for-Groups eligibility schedule if its object ID changes.'
}
try {
    foreach ($g in @(Get-GraphCollection -Uri 'https://graph.microsoft.com/v1.0/groups?$filter=isAssignableToRole eq true&$select=id,displayName&$top=999' -Activity 'Role-assignable groups')) {
        $rgid = [string](Get-PropertyValue $g 'id')
        if (-not $rgid -or $caGroupIds.Contains($rgid) -or $script:groupActiveRoleMap.ContainsKey($rgid) -or $script:groupEligibleRoleMap.ContainsKey($rgid) -or $azureGroupAccessMap.ContainsKey($rgid)) { continue }
        $unusedRoleAssignable[$rgid] = [string](Coalesce (Get-PropertyValue $g 'displayName') $rgid)
        Add-Finding -CheckId 'GROUP-ROLEASSIGNABLE-UNUSED' -Severity 'Low' -Area 'Entra groups' -Object $unusedRoleAssignable[$rgid] -Detail 'Role-assignable group holds no Entra role (active or eligible) and no Azure role, and no Conditional Access policy references it.' -Remediation 'Delete the group if it is no longer needed, or assign the role it was created for.'
    }
} catch {
    Write-CollectionFailure "Role-assignable group lookup failed: $($_.Exception.Message)"
}
foreach ($gid in ($pimGroupGids | Sort-Object)) {
    $activeRoles = @(if ($script:groupActiveRoleMap.ContainsKey($gid)) { $script:groupActiveRoleMap[$gid] } else { @() })
    $eligibleRoles = @(if ($script:groupEligibleRoleMap.ContainsKey($gid)) { $script:groupEligibleRoleMap[$gid] } else { @() })
    $gname = if ($script:roleAssignmentGroupMap.ContainsKey($gid)) {
        [string]$script:roleAssignmentGroupMap[$gid].GroupName
    } else { $gid }
    $pim = Get-PimGroupPolicyDetail -GroupId $gid
    $roleAssignable = (Get-GroupDetail -GroupId $gid).RoleAssignable
    $members = Get-GroupMemberUpns -GroupId $gid
    $eligibleMembers = if ($pim.Enabled -eq 'Yes') {
        Get-PimGroupMemberUpns -GroupId $gid -Kind eligibilityScheduleInstances
    } else { '' }
    $activeMembers = if ($pim.Enabled -eq 'Yes') {
        Get-PimGroupMemberUpns -GroupId $gid -Kind assignmentScheduleInstances
    } else { '' }
    $permanentMembers = @(if ($pim.Enabled -eq 'Yes' -and $script:groupReport["assignmentScheduleInstances-$gid"]?.status -eq 200) {
            Get-PermanentGroupMembers -Members $members -ActiveMembers $activeMembers
        })
    $groupIssues = [System.Collections.Generic.List[string]]::new()
    if ($permanentMembers.Count -and ($activeRoles.Count -or $eligibleRoles.Count)) {
        $msg = "PIM for Groups is enabled but $($permanentMembers.Count) member(s) are permanent and bypass activation: $($permanentMembers -join ', ')."
        $null = $groupIssues.Add($msg)
        Add-Finding -CheckId 'PIMGROUP-PERMANENT-MEMBERS' -Severity 'High' -Area 'PIM for Groups' -Object $gname -Detail $msg -Remediation 'Remove the permanent members and add them back as eligible members.'
    }
    if ($unusedRoleAssignable.ContainsKey($gid)) { $null = $groupIssues.Add('Role-assignable group holds no Entra or Azure role and is not used by Conditional Access.') }
    $nested = @(Get-NestedGroupNames -GroupId $gid)
    $nestedIssue = Add-GroupNestedFinding -GroupId $gid -GroupName $gname -Nested $nested
    if ($nestedIssue) { $null = $groupIssues.Add($nestedIssue) }
    $owner = Get-GroupOwnerDetail -GroupId $gid
    if ($activeRoles.Count -or $eligibleRoles.Count -or $azureGroupAccessMap.ContainsKey($gid)) {
        $ownerIssue = Add-GroupOwnerFinding -GroupName $gname -Owner $owner
        if ($ownerIssue) { $null = $groupIssues.Add($ownerIssue) }
    }
    $null = $pimGroupRows.Add([PSCustomObject]@{
            'Group name'               = $gname
            'Group ID'                 = $gid
            'Role assignable'          = $roleAssignable
            'Membership type'          = $(if (Test-GroupIsDynamic -GroupId $gid) { 'Dynamic' } else { 'Assigned' })
            'PIM for Groups enabled'   = $pim.Enabled
            'Max activation time'      = $pim.MaxActivation
            'Justification required'   = $pim.JustificationRequired
            'Members (UPNs)'           = $members
            'Eligible members (UPNs)'  = $eligibleMembers
            'Active members (UPNs)'    = $activeMembers
            'Permanent members (UPNs)' = ($permanentMembers -join "`n")
            'Owners (UPNs)'            = ($owner.Owners -join "`n")
            'Eligible owners (UPNs)'   = ($owner.EligibleOwners -join "`n")
            'Nested groups'            = ($nested -join "`n")
            'issues'                   = ($groupIssues -join "`n`n")
            'Active Entra roles'       = (($activeRoles | Sort-Object -Unique) -join "`n")
            'Eligible Entra roles'     = (($eligibleRoles | Sort-Object -Unique) -join "`n")
        })
}
$pimGroupRows = @($pimGroupRows | Sort-Object 'Group name')
$pimGroupData = if ($pimGroupRows.Count) { $pimGroupRows } else {
    @([PSCustomObject]@{ Notice = 'No groups holding an Entra role (and no -NamingPrefix groups) were found.' })
}
Write-Host "Entra Groups rows: $($pimGroupRows.Count)" -ForegroundColor Green
# --- Azure Groups sheet: every non-empty group holding Azure RBAC or PIM for Azure resources access (collected in Phase 2A) ---
Write-Host "`nBuilding Azure Groups sheet data..." -ForegroundColor Cyan
$azureGroupRows = [System.Collections.Generic.List[object]]::new()
foreach ($gid in ($azureGroupAccessMap.Keys | Sort-Object)) {
    $members = Get-GroupMemberUpns -GroupId $gid
    if (-not $members) { continue }  # "that have members" - empty groups grant nobody anything
    $detail = Get-GroupDetail -GroupId $gid
    $gname = $detail.Name
    $roleAssignable = $detail.RoleAssignable
    $pim = Get-PimGroupPolicyDetail -GroupId $gid
    $a = $azureGroupAccessMap[$gid]
    $permanentPairs = @(Get-AzurePermanentPairs -Access $a)
    $activePairs = @($a.Active | Sort-Object -Unique)
    $privilegedPairs = @($a.Privileged | Sort-Object -Unique)
    $activeRoles = @(if ($script:groupActiveRoleMap.ContainsKey($gid)) { $script:groupActiveRoleMap[$gid] } else { @() })
    $eligibleRoles = @(if ($script:groupEligibleRoleMap.ContainsKey($gid)) { $script:groupEligibleRoleMap[$gid] } else { @() })
    $eligibleMembers = if ($pim.Enabled -eq 'Yes') {
        Get-PimGroupMemberUpns -GroupId $gid -Kind eligibilityScheduleInstances
    } else { '' }
    $activeMembers = if ($pim.Enabled -eq 'Yes') {
        Get-PimGroupMemberUpns -GroupId $gid -Kind assignmentScheduleInstances
    } else { '' }
    $permanentMembers = @(if ($pim.Enabled -eq 'Yes' -and $script:groupReport["assignmentScheduleInstances-$gid"]?.status -eq 200) {
            Get-PermanentGroupMembers -Members $members -ActiveMembers $activeMembers
        })
    $findings = [System.Collections.Generic.List[string]]::new()
    $addFinding = {
        param(
            [string]$CheckId,
            [string]$Severity,
            [string]$Detail,
            [string]$Remediation,
            [string]$Area = 'Azure RBAC'
        )
        $null = $findings.Add($Detail)
        Add-Finding -CheckId $CheckId -Severity $Severity -Area $Area -Object $gname -Detail $Detail -Remediation $Remediation
    }
    foreach ($p in $permanentPairs) {
        $mediatedByPim = $pim.Enabled -eq 'Yes' -and $script:groupReport["assignmentScheduleInstances-$gid"]?.status -eq 200 -and -not $permanentMembers.Count
        & $addFinding 'AZ-GROUP-PERMANENT-ROLE' $(if ($mediatedByPim) { 'Info' } elseif ($privilegedPairs -contains $p) { 'High' } else { 'Low' }) "permanent (non-PIM) Azure role assignment: $p$(if ($mediatedByPim) {'; group access is mediated by PIM for Groups because there are no permanent members.'} else {' (use PIM for Azure resources).'})" $(if ($mediatedByPim) {
                'Verify PIM for Groups eligibility and approval controls; no change to the Azure role assignment is required for this access path.'
            } else {
                'Make the Azure assignment eligible (PIM for Azure resources), or enable PIM for Groups on this group.'
            })
    }
    foreach ($p in $privilegedPairs) {
        & $addFinding 'AZ-GROUP-PRIVILEGED-ROLE' 'Medium' "privileged Azure role granted through group membership: $p" 'Keep ownership and membership of this group tightly controlled (PIM for Groups, access reviews).'
    }
    # Eligible-only access is not standing: members still have to activate through PIM for Azure resources.
    $standingPairs = @(Get-AzureStandingPairs -Access $a)
    if ($pim.Enabled -like 'No*' -and $standingPairs.Count) {
        & $addFinding 'AZ-GROUP-STANDING-MEMBERS' $(if (@($standingPairs | Where-Object { $privilegedPairs -contains $_ }).Count) { 'High' } else { 'Medium' }) "membership is permanent: PIM for Groups is not enabled, so $(@($members -split "`n").Count) member(s) hold standing Azure access: $($standingPairs -join '; ')." 'Enable PIM for Groups and make members eligible, or make the Azure assignment eligible.'
    }
    if ($permanentMembers.Count) {
        & $addFinding 'PIMGROUP-PERMANENT-MEMBERS' 'High' "PIM for Groups is enabled but $($permanentMembers.Count) member(s) are permanent and bypass activation: $($permanentMembers -join ', ')." 'Remove the permanent members and add them back as eligible members.' 'PIM for Groups'
    }
    if ($privilegedPairs.Count -and $roleAssignable -eq 'No') {
        & $addFinding 'AZ-GROUP-NOT-ROLEASSIGNABLE' 'Medium' "grants privileged Azure access ($($privilegedPairs -join '; ')) but is not role-assignable, so Groups Administrators, User Administrators and group owners can change its membership." 'Move the Azure role assignment to a role-assignable group (the setting cannot be changed on an existing group).'
    }
    if ($roleAssignable -eq 'Yes' -and (@($activeRoles).Count -or @($eligibleRoles).Count)) {
        & $addFinding 'AZ-GROUP-ENTRA-AND-AZURE' 'Medium' 'group grants BOTH Entra directory roles and Azure resource roles - split these into separate groups.' 'Use separate groups for Entra roles and Azure roles.'
    }
    $owner = Get-GroupOwnerDetail -GroupId $gid
    $ownerIssue = Add-GroupOwnerFinding -GroupName $gname -Owner $owner
    if ($ownerIssue) { $null = $findings.Add($ownerIssue) }
    $nested = @(Get-NestedGroupNames -GroupId $gid)
    $nestedIssue = Add-GroupNestedFinding -GroupId $gid -GroupName $gname -Nested $nested
    if ($nestedIssue) { $null = $findings.Add($nestedIssue) }
    $null = $azureGroupRows.Add([PSCustomObject]@{
            'Group name'                                = $gname
            'Group ID'                                  = $gid
            'Role assignable'                           = $roleAssignable
            'Membership type'                           = $(if (Test-GroupIsDynamic -GroupId $gid) { 'Dynamic' } else { 'Assigned' })
            'PIM for Groups enabled'                    = $pim.Enabled
            'Max activation time'                       = $pim.MaxActivation
            'Justification required'                    = $pim.JustificationRequired
            'Members (UPNs)'                            = $members
            'Eligible members (UPNs)'                   = $eligibleMembers
            'Active members (UPNs)'                     = $activeMembers
            'Permanent members (UPNs)'                  = ($permanentMembers -join "`n")
            'Owners (UPNs)'                             = ($owner.Owners -join "`n")
            'Eligible owners (UPNs)'                    = ($owner.EligibleOwners -join "`n")
            'Nested groups'                             = ($nested -join "`n")
            'issues'                                    = ($findings -join "`n`n")
            'Active Entra roles'                        = (($activeRoles | Sort-Object -Unique) -join "`n")
            'Eligible Entra roles'                      = (($eligibleRoles | Sort-Object -Unique) -join "`n")
            'Azure Tier'                                = Get-AzureTier -Pairs @(@($a.Permanent) + @($a.Eligible) + @($a.Active))
            'Azure resource / scope'                    = (@($a.Scopes | Sort-Object -Unique) -join "`n")
            'Permanent Azure roles (role @ scope)'      = ($permanentPairs -join "`n")
            'Eligible Azure roles - PIM (role @ scope)' = (@($a.Eligible | Sort-Object -Unique) -join "`n")
            'Active Azure roles - PIM (role @ scope)'   = ($activePairs -join "`n")
        })
}
# A failed sweep must never masquerade as a clean "nothing found" result.
$azureGroupData = if ($azureGroupRows.Count) {
    @($azureGroupRows | Sort-Object 'Group name')
} elseif ($azureSweepError) {
    @([PSCustomObject]@{
            Notice = "Azure access could not be queried - this sheet is INCOMPLETE, not empty. Error: $azureSweepError"
        })
} else {
    @([PSCustomObject]@{
            Notice = 'No non-empty groups with Azure RBAC or PIM for Azure resources access were found.'
        })
}
Write-Host "Azure Groups rows: $($azureGroupRows.Count)" -ForegroundColor $(if ($azureSweepError) { 'Yellow' } else { 'Green' })
$azurePolicyData = if ($azurePolicyRows.Count) {
    @($azurePolicyRows | Sort-Object Scope, Role)
} else {
    @([PSCustomObject]@{
            Notice = $(if ($azureSweepError) { "Azure access could not be queried - this sheet is INCOMPLETE, not empty. Error: $azureSweepError" } else { 'No PIM for Azure resources policies were returned for the swept scopes.' })
        })
}
# --- Build No-MFA sheet rows (excluded CA policies replaces the old exclusion-group column at col M) ---
Write-Host "`nBuilding No MFA sheet data..." -ForegroundColor Cyan
Start-AuditPhase 'No MFA worksheet'
$noMfaRows = [System.Collections.Generic.List[object]]::new()
$addedIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($row in $issues) {
    $acct = [string](Get-PropertyValue $row 'UserAccount')
    $uid = $null
    if ($acct -and $upnToUserId.ContainsKey($acct.ToLowerInvariant())) {
        $uid = $upnToUserId[$acct.ToLowerInvariant()]
    }
    if (-not $uid -and $script:noMfaUserIds.Contains($acct)) { $uid = $acct }
    if (-not $uid -or -not $script:noMfaUserIds.Contains($uid)) { continue }
    $og = [string](Get-PropertyValue $row $ColOtherGroups)
    $tier = if ([bool](Get-PropertyValue $row 'HasPrivilegedAccess')) {
        [string](Get-PropertyValue $row $ColHighestTier)
    } else { 'n/a' }
    $null = $noMfaRows.Add([PSCustomObject]@{
            DisplayName         = Get-PropertyValue $row 'DisplayName'
            UserAccount         = Get-PropertyValue $row 'UserAccount'
            $ColCompany         = Get-PropertyValue $row $ColCompany
            $ColManagerEmail    = Get-PropertyValue $row $ColManagerEmail
            $ColHighestTier     = $tier
            $ColOnPremSync      = Get-PropertyValue $row $ColOnPremSync
            $ColAccountEnabled  = Get-PropertyValue $row $ColAccountEnabled
            $ColLastSignIn      = Get-PropertyValue $row $ColLastSignIn
            $ColLicenseAssigned = Get-PropertyValue $row $ColLicenseAssigned
            $ColGroups          = Get-PropertyValue $row $ColGroups
            $ColPrefixGroups    = Get-PropertyValue $row $ColPrefixGroups
            $ColAzureRoles      = Get-PropertyValue $row $ColAzureRoles
            $ColAzureTier       = Get-PropertyValue $row $ColAzureTier
            $ColOtherGroups     = $og
            $ColDirectAssign    = Get-PropertyValue $row $ColDirectAssign
            $ColExcludedCa      = Get-PropertyValue $row $ColExcludedCa
        })
    $null = $addedIds.Add($uid)
}
foreach ($uid in ($script:noMfaUserIds | Sort-Object)) {
    if ($addedIds.Contains($uid)) { continue }
    $rec = if ($script:userEnrichmentCache.ContainsKey($uid)) { $script:userEnrichmentCache[$uid] } else { $null }
    $acct = if ($rec -and $rec.UPN) { $rec.UPN } else { $uid }
    $og = if ($script:userOtherGroupsMap.ContainsKey($uid) -and $script:userOtherGroupsMap[$uid].Count) {
        ($script:userOtherGroupsMap[$uid] | Sort-Object) -join "`n"
    } else { '' }
    $roles2 = @(if ($script:userRoleMap.ContainsKey($uid)) { $script:userRoleMap[$uid] } else { @() })
    $groupCols = Get-UserGroupColumns -UserId $uid
    $null = $noMfaRows.Add([PSCustomObject]@{
            DisplayName         = if ($rec) { $rec.DisplayName } else { $null }
            UserAccount         = $acct
            $ColCompany         = if ($rec) { $rec.Company } else { $null }
            $ColManagerEmail    = if ($rec) { $rec.ManagerEmail } else { $null }
            $ColHighestTier     = if ($roles2.Length) { Get-HighestTier -RoleNames $roles2 } else { 'n/a' }
            $ColOnPremSync      = if ($rec) { $rec.OnPremSync } else { $false }
            $ColAccountEnabled  = if ($rec) { $rec.AccountEnabled } else { $null }
            $ColLastSignIn      = if ($rec) { $rec.LastSignIn } else { $null }
            $ColLicenseAssigned = if ($rec) { $rec.Licenses } else { '' }
            $ColGroups          = $groupCols.Role
            $ColPrefixGroups    = $groupCols.Prefix
            $ColAzureRoles      = $(if ($script:userAzureAccessMap.ContainsKey($uid)) {
                    (@($script:userAzureAccessMap[$uid]) | Sort-Object) -join "`n"
                } else { '' })
            $ColAzureTier       = $(if ($script:userAzureAccessMap.ContainsKey($uid)) {
                    Get-AzureTier -Pairs @($script:userAzureAccessMap[$uid])
                } else { '' })
            $ColOtherGroups     = $og
            $ColDirectAssign    = ''
            $ColExcludedCa      = Get-UserCaExclusions -UserId $uid
        })
}
$noMfaRows = @($noMfaRows | Sort-Object UserAccount)
Write-Host "No MFA sheet rows: $($noMfaRows.Count)" -ForegroundColor Green
# --- Build Conditional Access documentation sheet (all-empty columns dropped) ---
Start-AuditPhase 'Conditional Access worksheet'
Write-Host "`nBuilding Conditional Access sheet data..." -ForegroundColor Cyan
$script:locationsFailed = $false
$servicePrincipals = $null
$inventoryFailed = $false
if ($ExportConditionalAccess) {
    try {
        $servicePrincipals = Invoke-WithRetry -Description 'Service principals (CA export)' -Operation {
            Get-MgServicePrincipal -All -PageSize 100 -Property 'id,appId,displayName,servicePrincipalType,appOwnerOrganizationId,tags' -ErrorAction Stop
        }
        foreach ($sp in $servicePrincipals) { Add-SpName $sp }
    } catch {
        $inventoryFailed = $true
        Write-CollectionFailure "CA export service principal inventory failed: $($_.Exception.Message)"
    }
}
if (-not $ExportConditionalAccess -or $inventoryFailed) {
    try { Read-CaSpNames $caPolicies } catch { Write-CollectionFailure "CA application names incomplete: $($_.Exception.Message)" }
}
$caRows = @(Remove-EmptyColumns -Rows (Build-ConditionalAccessRows))
$caData = if ($caRows.Count) { $caRows } else {
    @([PSCustomObject]@{ Notice = 'No conditional access policies returned (or the query failed).' })
}
Write-Host "Conditional Access rows: $($caRows.Count); columns kept: $(if ($caRows.Count) { @($caRows[0].PSObject.Properties.Name).Count } else { 0 })" -ForegroundColor Green
# --- Conditional Access offline export: another script reads this JSON, so keep the SDK cmdlets, the key names and ConvertTo-Json -Depth 25 ---
$caExportStatus = 'Not requested'
if ($ExportConditionalAccess) {
    Start-AuditPhase 'Conditional Access offline export'
    Write-Host "`nWriting Conditional Access offline export..." -ForegroundColor Cyan
    $CaExportPath = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($OutputPath), 'ca-offline-export.json')
    $caExportTempPath = "$CaExportPath.$([guid]::NewGuid().ToString('N')).tmp"
    try {
        if ($inventoryFailed -or $script:locationsFailed) { throw 'Required CA inventory incomplete; not writing the offline export.' }
        & {
            # @() inside each retried block stops a retry repeating pages already returned; none outside, so one item stays a JSON object as before.
            $tenant = $script:organization
            $policies = Invoke-WithRetry -Description 'CA policies (CA export)' -Operation { @(Get-MgBetaIdentityConditionalAccessPolicy -All -ErrorAction Stop) }
            $authStrengthPolicies = Invoke-WithRetry -Description 'Authentication strengths (CA export)' -Operation {
                @(Get-MgBetaPolicyAuthenticationStrengthPolicy -All -ErrorAction Stop)
            }
            $objectIds = [System.Collections.Generic.HashSet[string]]::new()
            foreach ($p in $policies) {
                $u = if ($null -ne $p.Conditions) { $p.Conditions.Users }
                if ($null -eq $u) { continue }
                foreach ($id in @($u.IncludeUsers + $u.ExcludeUsers + $u.IncludeGroups + $u.ExcludeGroups + $u.IncludeRoles + $u.ExcludeRoles)) {
                    if ($id -match '^[0-9a-fA-F-]{36}$') { [void]$objectIds.Add($id) }
                }
            }
            # An object that cannot be read (for example a deleted user) is written as null, as before.
            $directoryObjects = foreach ($id in $objectIds) {
                try {
                    Invoke-WithRetry -Description "Directory object $id (CA export)" -Operation { Get-MgDirectoryObject -DirectoryObjectId $id -ErrorAction Stop }
                } catch {
                    Write-Verbose "Directory object $id not resolved: $($_.Exception.Message)"
                    $null
                }
            }
            $export = [ordered]@{
                tenantId                       = $tenant.Id
                tenantDisplayName              = $tenant.DisplayName
                conditionalAccessPolicies      = $policies
                namedLocations                 = $script:exportLocations
                servicePrincipals              = $servicePrincipals
                directoryObjects               = $directoryObjects
                authenticationStrengthPolicies = $authStrengthPolicies
                subscribedSkus                 = $subscribedSkus
            }
            $export | ConvertTo-Json -Depth 25 | Out-File -LiteralPath $caExportTempPath -Encoding utf8
            Write-Host "Prepared $CaExportPath ($(@($policies).Count) CA policies, $(@($servicePrincipals).Count) service principals, $(@($directoryObjects | Where-Object { $_ }).Count) of $($objectIds.Count) referenced directory objects resolved)" -ForegroundColor DarkGray
        }
        Move-Item -LiteralPath $caExportTempPath -Destination $CaExportPath -Force -ErrorAction Stop
        Write-Host "Saved $CaExportPath" -ForegroundColor Green
        $caExportStatus = $CaExportPath
    } catch {
        $caExportStatus = "failed: $($_.Exception.Message)"
        Write-CollectionFailure "Conditional Access offline export failed: $($_.Exception.Message)"
    } finally {
        if (Test-Path -LiteralPath $caExportTempPath) { Remove-Item -LiteralPath $caExportTempPath -Force }
    }
    $servicePrincipals = $null
}
# --- Console summary ---
Write-Host "`nSummary" -ForegroundColor Cyan
@(
    "Script version:                      $ScriptVersion"
    "Graph module version pinned:         $GraphModuleVersion"
    "Bulk users loaded:                   $($bulkUserLookup.Count)"
    "Tenant SKUs loaded:                  $($skuNameMap.Count)"
    "Users without MFA (Member type):     $($script:noMfaUserIds.Count)"
    "Auth context references loaded:      $($authContextMap.Count)"
    "Roles returned:                      $totalRolesReturned"
    "Role groups discovered:              $($groupTargets.Count - $totalPrefixGroupsAdded)"
) | ForEach-Object { Write-Host $_ }
if ($NamingPrefix) {
    Write-Host "Prefix groups added (new):           $totalPrefixGroupsAdded  (prefix: '$NamingPrefix')"
}
@(
    "Total groups for membership:         $($groupTargets.Count)"
    "User membership hits:                $totalUserHits"
    "Unique users in pipeline:            $uniqueUserCount"
    "Direct active assignment subjects:   $($script:directActiveAssignments.Count)"
    "Direct eligible assignment subjects: $($script:directEligibleAssignments.Count)"
    "On-prem synced users:                $syncedCount"
    "Cloud-native users:                  $cloudNativeCount"
    "Sign-in data misses:                 $totalSignInMisses"
    "Users excluded from active CA:       $($script:userCaExclusionMap.Count)"
    "Issue rows (total):                  $($issues.Count)"
    "   active admins:                    $($activeRows.Count)"
    "   inactive admins:                  $($inactiveRows.Count)"
    "   no MFA issues:                    $($noMfaRows.Count)"
    "Tier 0 role reduction rows:          $($tier0ReductionRows.Count)"
    "Entra Groups rows:                   $($pimGroupRows.Count)"
    "PIM-for-Groups enabled groups:       $(@($script:pimGroupEnabledCache.Values | Where-Object { $_ }).Count) of $($script:pimGroupEnabledCache.Count) checked"
    "Dynamic groups skipped (no PIM):     $(@($script:groupIsDynamicCache.Values | Where-Object { $_ }).Count)"
    "Azure group principals found:        $($azureGroupAccessMap.Count)"
    "Azure Groups rows (with members):    $($azureGroupRows.Count)"
    "Azure users assigned directly:       $($azureUserAccessMap.Count)"
    "Users with privileged Azure access:  $($script:azurePrivilegedUserIds.Count)"
    "Workload identity rows:              $($workloadRows.Count)"
    "Findings:                            $($script:findingRows.Count) ($((@($script:findingRows | Group-Object Severity | ForEach-Object { "$($_.Name) $($_.Count)" })) -join ', '))"
    "PIM-enabled groups w/ eligible mbrs: $($script:groupPimEligibleMemberMap.Count)"
    "Conditional Access policy rows:      $($caRows.Count)"
) | ForEach-Object { Write-Host $_ }
if ($azureSweepError) {
    Write-Host "Azure sweep ERROR:                   $azureSweepError" -ForegroundColor Yellow
}
Write-Host ''
Write-Host 'Failed groups:' -ForegroundColor Yellow
if (-not $groupFailures.Count) { Write-Host '  None' -ForegroundColor Green }
else {
    foreach ($f in ($groupFailures | Sort-Object)) { Write-Host "  - $f" -ForegroundColor Yellow }
}
# --- Summary sheet data ---
$RunEndUtc = (Get-Date).ToUniversalTime()
$summary = [ordered]@{
    'Tenant'                = $ReportTenantName
    'Tenant ID'             = $ReportTenantId
    'Signed-in account'     = $ReportAccount
    'Run start (UTC)'       = $RunStartUtc.ToString('yyyy-MM-dd HH:mm:ss')
    'Run end (UTC)'         = $RunEndUtc.ToString('yyyy-MM-dd HH:mm:ss')
    'Script version'        = $ScriptVersion
    'Graph module version'  = $GraphModuleVersion
    'Output file'           = $OutputPath
    'CA offline export'     = $caExportStatus
    '-NamingPrefix'         = $NamingPrefix
    '-ServiceAccountPrefix' = $ServiceAccountPrefix
    '-AzureSubscriptionId'  = $(if ($AzureSubscriptionId) { $AzureSubscriptionId } else {
            '(all management groups and enabled subscriptions)'
        })
    'Break-glass accounts'  = $(if ($breakGlassStatus.Count) {
            ($breakGlassStatus.GetEnumerator() | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join "`n"
        } else { 'not supplied' })
}
$summary['Global Administrators (active)'] = [string]$gaCounts.Active
$summary['Global Administrators (eligible)'] = [string]$gaCounts.Eligible
$summary['Global Administrators (distinct users)'] = [string]$gaCounts.Distinct
$summary['Global Administrator share of Tier 0-1 users'] = [string]$gaCounts.Share
$summary['Authentication methods'] = $authMethods.Status
foreach ($sev in 'Critical', 'High', 'Medium', 'Low', 'Info') {
    $summary["Findings: $sev"] = @($script:findingRows | Where-Object { $_.Severity -eq $sev }).Count
}
foreach ($pair in @(
        @('PIM Role Configurations', @($report).Count), @('active admins', $activeRows.Count),
        @('inactive admins', $inactiveRows.Count), @('Tier 0 role reduction', @($tier0ReductionRows).Count),
        @('entra groups', $pimGroupRows.Count), @('azure groups', $azureGroupRows.Count),
        @('Azure Role Policies', $azurePolicyRows.Count), @('Workload Identities', $workloadRows.Count),
        @('No MFA', $noMfaRows.Count), @('Conditional Access', $caRows.Count)
    )) {
    $summary["Rows: $($pair[0])"] = $pair[1]
}
$summary['Azure scopes swept'] = if (@($azScopes).Count) { @($azScopes) -join "`n" } else { 'None' }
$summary['Azure sweep error'] = if ($azureSweepError) { $azureSweepError } else { 'None' }
$summary['Root scope (/)'] = $rootScopeStatus
$summary['Failed groups'] = if ($groupFailures.Count) { ($groupFailures | Sort-Object) -join "`n" } else { 'None' }
$summary['Collection errors'] = if ($script:collectionFailures.Count) {
    "INCOMPLETE: $($script:collectionFailures.Count) error(s). First 20:`n" + (($script:collectionFailures | Select-Object -First 20) -join "`n")
} else { 'None' }
$summaryData = @($summary.GetEnumerator() | ForEach-Object {
        [PSCustomObject]@{ Item = [string]$_.Key; Value = [string]$_.Value }
    })
# --- Workbook export (Sheet 1 first, then append the issue + CA sheets) ---
Start-AuditPhase 'Workbook assembly'
$activeData = if ($activeRows.Count) {
    @($activeRows   | Select-Object * -ExcludeProperty HasPrivilegedAccess)
} else {
    @([PSCustomObject]@{ Notice = 'No active-account users found in the PIM role pipeline.' })
}
$inactiveData = if ($inactiveRows.Count) {
    @($inactiveRows | Select-Object * -ExcludeProperty HasPrivilegedAccess)
} else {
    @([PSCustomObject]@{ Notice = 'No inactive-account users found in the PIM role pipeline.' })
}
$noMfaData = if ($noMfaRows.Count) {
    $noMfaRows
} else {
    @([PSCustomObject]@{ Notice = $(if ($registrationError) { "Authentication registration INCOMPLETE: $registrationError" } else { 'No users without MFA found.' }) })
}
$severityRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }
$findingsData = if ($script:findingRows.Count) {
    @($script:findingRows | Sort-Object { $severityRank[$_.Severity] }, CheckId, Object)
} else {
    @([PSCustomObject]@{ Notice = 'No findings.' })
}
$pkg = [OfficeOpenXml.ExcelPackage]::new()
$longValues = [Collections.Generic.List[object]]::new()
$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$workbookTempPath = [System.IO.Path]::Combine(
    [System.IO.Path]::GetDirectoryName($resolvedOutputPath),
    ".$([System.IO.Path]::GetFileName($resolvedOutputPath)).$([guid]::NewGuid().ToString('N')).tmp.xlsx"
)
try {
    try {
        $excel = @{ ExcelPackage = $pkg; FreezeTopRow = $true; BoldTopRow = $true; TableStyle = 'Medium2'; PassThru = $true }
        Split-LongCells $findingsData 'Findings'
        $null = $findingsData | Export-Excel @excel -WorksheetName 'Findings' -AutoFilter
        Set-SheetWidths -Worksheet $pkg.Workbook.Worksheets['Findings'] -Widths $FindingWidths
        Split-LongCells $summaryData 'Summary'
        $null = $summaryData | Export-Excel @excel -WorksheetName 'Summary' -NoNumberConversion 'Value'
        Set-SheetWidths -Worksheet $pkg.Workbook.Worksheets['Summary'] -Widths @(30, 100)
        $roleRows = @($report | Sort-Object RiskCategory, RoleName)
        Split-LongCells $roleRows 'PIM Role Configurations'
        $null = $roleRows | Export-Excel @excel -WorksheetName 'PIM Role Configurations' -AutoSize -AutoFilter
        $ws1 = $pkg.Workbook.Worksheets['PIM Role Configurations']
        $ws1.Column(3).Width = 50
        $ws1.Column(4).Width = 50
        $ws1.Column(6).Width = 25
        $ws1.Column(7).Width = 18
        $ws1.Column(8).Width = 35
        $ws1.Column(9).Width = 50
        Set-ExcelRange -Worksheet $ws1 -Range $ws1.Dimension.Address -WrapText
        foreach ($t in @(
            @{ Data = $activeData; Name = 'active admins'; Widths = $IssueWidths }
            @{ Data = $inactiveData; Name = 'inactive admins'; Widths = $IssueWidths }
            @{ Data = $tier0ReductionRows; Name = 'Tier 0 role reduction'; Widths = $Tier0Widths }
            @{ Data = $pimGroupData; Name = 'entra groups'; Widths = $PimGroupWidths }
            @{ Data = $azureGroupData; Name = 'azure groups'; Widths = $AzureGroupWidths }
            @{ Data = $azurePolicyData; Name = 'Azure Role Policies'; Widths = $AzurePolicyWidths }
            @{ Data = $workloadData; Name = 'Workload Identities'; Widths = $WorkloadWidths }
            @{ Data = $noMfaData; Name = 'No MFA'; Widths = $NoMfaWidths }
            )) {
            Split-LongCells $t.Data $t.Name
            $null = $t.Data | Export-Excel @excel -WorksheetName $t.Name -AutoFilter
            Set-SheetWidths -Worksheet $pkg.Workbook.Worksheets[$t.Name] -Widths $t.Widths
        }
        # Conditional Access sheet: dynamic columns -> AutoSize then cap width at 55 and wrap
        Split-LongCells $caData 'Conditional Access'
        $null = $caData | Export-Excel @excel -WorksheetName 'Conditional Access' -AutoSize -AutoFilter
        $wsCa = $pkg.Workbook.Worksheets['Conditional Access']
        for ($c = 1; $c -le $wsCa.Dimension.Columns; $c++) {
            if ($wsCa.Column($c).Width -gt 55) { $wsCa.Column($c).Width = 55 }
        }
        Set-ExcelRange -Worksheet $wsCa -Range $wsCa.Dimension.Address -WrapText
        if ($longValues.Count) {
            $null = $longValues | Export-Excel @excel -WorksheetName 'Long values' -AutoFilter -NoNumberConversion 'Text'
            Set-SheetWidths -Worksheet $pkg.Workbook.Worksheets['Long values'] -Widths @(30, 12, 45, 10, 90)
        }
        Start-AuditPhase 'Workbook save'
        if ($PerformanceDiagnostics) {
            $null = $script:performanceRows | Export-Excel @excel -WorksheetName 'Performance' -AutoFilter -AutoSize
        }
        foreach ($worksheet in @($pkg.Workbook.Worksheets)) { Hide-EmptyColumns $worksheet }
        $pkg.SaveAs([IO.FileInfo]$workbookTempPath)
    } finally {
        $pkg.Dispose()
    }
    Move-Item -LiteralPath $workbookTempPath -Destination $resolvedOutputPath -Force -ErrorAction Stop
} finally {
    if (Test-Path -LiteralPath $workbookTempPath) { Remove-Item -LiteralPath $workbookTempPath -Force }
}
Start-AuditPhase
if ($script:collectionFailures.Count) {
    Write-Warning "Completed with incomplete data; report saved to $OutputPath."
    throw "Audit completed with $($script:collectionFailures.Count) collection error(s). The incomplete workbook was saved to $OutputPath."
}
Write-Host ''
Write-Host "Done. v$ScriptVersion saved to $OutputPath" -ForegroundColor Green
