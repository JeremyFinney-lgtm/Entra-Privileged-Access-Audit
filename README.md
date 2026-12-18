# Entra Privileged Access Audit

A read-only PowerShell audit of privileged access in Microsoft Entra ID, Microsoft 365 and Azure. It covers PIM, role-assignable groups, admin accounts, break-glass accounts, workload identities and Conditional Access. Results are exported to an Excel workbook, with findings mapped to the CIS Microsoft 365 Foundations Benchmark, Microsoft Zero Trust Assessment, Maester and CISA SCuBA.

> **The audit is read-only.** `Invoke-PrivilegedAccessAudit.ps1` requests only `*.Read*` Microsoft Graph permissions and Azure Reader access, and makes no changes to the tenant. The separate test-tenant script (see [Development and testing](#development-and-testing)) does make changes.

## What it checks

| Area | Examples |
|---|---|
| Entra roles and PIM | Permanent active assignments to Tier 0 roles, activation controls (MFA, approval, justification, maximum duration), approvers, notifications, Global Administrator count, roles Microsoft marks as privileged |
| Groups | Role-assignable groups without PIM for Groups, permanent members of PIM-enabled groups, privileged group owners, nested groups, unused role-assignable groups |
| Admin accounts | Synced (not cloud-only) admins, licensed admins with a mailbox or Office apps, guests with privileged roles, inactive admins, admins excluded from Conditional Access, no MFA or no phishing-resistant method registered |
| Emergency access | Existence, enabled state, Conditional Access exclusion and CIS 1.1.2 configuration of break-glass accounts |
| Azure | Standing Owner, User Access Administrator and RBAC Administrator access at the root, management groups and subscriptions; elevated access at `/`; PIM for Azure role policies |
| Workload identities | Service principals with Entra roles, privileged Azure roles or high-risk Graph application permissions; secrets, long-lived credentials, credentials on Microsoft first-party apps, owners |
| Conditional Access | One documented row per policy |

Every check ID, its severity and when it is raised are listed in [FINDINGS.md](FINDINGS.md). How the checks map to CIS, Zero Trust Assessment, Maester and CISA SCuBA, and what they do not cover, is in [FRAMEWORK-MAPPING.md](FRAMEWORK-MAPPING.md).

## Quick start

From this folder, in PowerShell 7:

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1
```

The script signs in interactively to Microsoft Graph and Azure. It writes `PrivilegedAccessAudit_<tenant>_<yyyyMMdd-HHmm>_v<version>.xlsx` (UTC timestamp) to the current folder. Open the **Findings** sheet first.

## Requirements

- PowerShell 7.6 or later.
- Modules: Microsoft Graph PowerShell **2.41.2** (pinned), `Az.Accounts`, `Az.Resources` and `ImportExcel`. Missing modules are installed automatically from registered PowerShell repositories with `-Scope CurrentUser -AllowClobber`. Installation requires repository access and PowerShellGet.
  - All `Microsoft.Graph.*` modules must use the same version. Graph 2.41.0+ isolates its sign-in dependencies from Az and ImportExcel.
- Run the script in a fresh process: `pwsh -NoProfile -File ...`. If another module has already loaded conflicting Microsoft sign-in libraries into the session, the script detects this and stops with instructions.
- An account with access to the target tenant and the required Microsoft Graph permissions, or an app registration with a certificate (see [Sign in as an app registration](#sign-in-as-an-app-registration-with-a-certificate)). The script requests Graph scopes when it needs them, including reconnecting an existing user session if required scopes are missing. Reconnection stays in the existing tenant; tenant admin consent may be required.
- Reports Reader, Security Reader or Global Reader to read registered authentication methods. Without one of these roles, those columns show `Unknown (403)`.
- Azure Reader on the scopes to sweep, for the Azure sheets.

## Usage

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 `
  -AzureSubscriptionId '<subscription-id>' `
  -NamingPrefix 'PIM-' `
  -ServiceAccountPrefix 'svc' `
  -BreakGlassUpn 'bg1@contoso.onmicrosoft.com,bg2@contoso.onmicrosoft.com'
```

| Parameter | Purpose |
|---|---|
| `-AzureSubscriptionId` | Limit the Azure sweep to one subscription. By default, every management group and every enabled subscription is swept. |
| `-NamingPrefix` | Also report groups whose display name starts with this prefix, with their transitive members, even without PIM or a directory role. Prefix membership alone does not classify a user as an Entra or Azure administrator. |
| `-ServiceAccountPrefix` | UPN prefix for service accounts. They stay in the report but do not raise direct active-assignment findings. |
| `-BreakGlassUpn` | Emergency-access accounts (see below). |
| `-OutputPath` | Workbook path. |
| `-ExportConditionalAccess` | Also write `ca-offline-export.json` in the workbook folder. This includes a full service principal inventory. |
| `-PerformanceDiagnostics` | Show collection timings and progress, and add a Performance worksheet. |
| `-ClientId`, `-TenantId`, `-CertificateThumbprint` | Sign in as an app registration (see below). |
| `-InstallMissingModules` | Retained for compatibility; missing modules are installed automatically. |

Run `Get-Help .\Invoke-PrivilegedAccessAudit.ps1 -Full` for the full help.

### Large tenants

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 -NamingPrefix 'PIM-' -PerformanceDiagnostics
```

The audit keeps the bulk user and sign-in query. It reads the authentication registration report once, reuses group memberships across Entra, Azure and Conditional Access, and requests managers and other memberships only for account worksheets. The Entra groups sheet still includes all matching prefix groups and their members.

The workload collector checks service principals with Entra roles, privileged Azure access or listed Graph permissions, plus Microsoft first-party credentials across the tenant. It normally requests credential metadata for these candidates only. For a dense workload population it can be cheaper to page the full collection and retain just the candidates. Without the offline export, the Conditional Access sheet looks up only referenced application and service principal names not already known.

With `-PerformanceDiagnostics`, compare phase duration, Graph and ARM calls, batch items, pages, retries, wait time, membership cache hits and misses, and process memory. Calls and latency are measured at the script's request wrappers; SDK-internal requests, retries and pages are not counted separately. Group processing time excludes shared network calls. The worksheet includes workbook assembly; the console also reports the final save. Check **Collection errors**, **Failed groups** and **Azure sweep error** in Summary before relying on the findings. An incomplete lookup is not evidence that no access exists.

### Emergency-access accounts

Pass emergency-access accounts with `-BreakGlassUpn`. For each account, the report checks the following:

- It exists and is enabled.
- It is excluded from the enabled Conditional Access policies that apply to it.
- It meets CIS 1.1.2: cloud-only, unlicensed, an active Global Administrator, and on an `*.onmicrosoft.com` domain.

The report also checks that two of the accounts are usable. These accounts are not flagged for CA exclusion, missing MFA, inactivity or a permanent Global Administrator assignment.

### Sign in as an app registration with a certificate

For unattended runs, the script can sign in to Microsoft Graph and Azure as an app registration instead of a user:

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 -ClientId '<application-id>' -TenantId '<directory-id>' -CertificateThumbprint '<thumbprint>'
```

All three parameters are required. Both IDs are on the app registration's **Overview** page. Set up the app once:

1. Upload the certificate's public key (`.cer`) under **Certificates & secrets**. The certificate, with its private key, must be in `Cert:\CurrentUser\My` or `Cert:\LocalMachine\My` for the account that runs the report.
2. Under **API permissions**, add these Microsoft Graph **application** permissions and grant admin consent: `RoleManagement.Read.Directory`, `RoleManagementPolicy.Read.AzureADGroup`, `PrivilegedEligibilitySchedule.Read.AzureADGroup`, `PrivilegedAssignmentSchedule.Read.AzureADGroup`, `EntitlementManagement.Read.All`, `AuditLog.Read.All`, `Directory.Read.All` and `Policy.Read.All`.
   - `Directory.Read.All` and `Policy.Read.All` also cover the narrower `User.Read.All`, `Group.Read.All`, `Application.Read.All`, `Organization.Read.All` and `Policy.Read.ConditionalAccess`.
   - `RoleManagement.Read.All` can replace `RoleManagement.Read.Directory`.
   - The app needs no Entra role. The report stops and names any missing permission.
3. For the Azure sheets, give the app Reader on the tenant root management group, or on each management group and subscription to sweep.

The Summary sheet shows the app as the signed-in account. Anyone with the certificate's private key can read the directory as the app, so protect the key accordingly.

## Output

The workbook contains these sheets:

| Sheet | Contents |
|---|---|
| Findings | One row per finding: check ID, severity, object, detail, remediation and framework references (CIS, Zero Trust Assessment, Maester and CISA test IDs) |
| Summary | Tenant, run time, version, parameters, Global Administrator counts, row and finding counts, Azure scopes swept, errors |
| PIM Role Configurations | One row per Entra role: assignments and PIM policy |
| Active and inactive admins | Anyone with an Entra role or a privileged Azure role, split by recent sign-in, with registered authentication methods |
| Tier 0 role reduction | Every path to each Tier 0 role |
| Entra groups, Azure groups | Role-granting and prefix groups, owners and PIM for Groups status |
| Azure Role Policies | PIM for Azure policy of privileged roles at each management group and subscription |
| Workload Identities | Privileged service principals, their credentials and owners |
| No MFA | Accounts without MFA registered |
| Conditional Access | One row per policy |
| Performance | Optional phase timing, collection and retry statistics (`-PerformanceDiagnostics`) |
| Long values | Only when a value exceeds Excel's 32,767-character cell limit. The original cell points here. Join the text parts in part-number order for the specified sheet, row and column. |

**Upgrade from v16.60:** Add `-ExportConditionalAccess` to any automation that consumes `ca-offline-export.json`. Without the switch the audit neither writes nor removes an existing JSON file. The Conditional Access worksheet is always included. The optional export preserves the Graph PowerShell object format for policies, named locations, service principals, referenced users, groups and roles, authentication strengths and subscribed SKUs.

> **Both files are sensitive.** They describe your tenant's privileged access and its weaknesses. Store them securely and never commit them; `.gitignore` excludes them. See [SECURITY.md](SECURITY.md).

## Development and testing

Run `.\tests\AuditPerformance.Tests.ps1` for an offline workbook and request regression check. It requires ImportExcel, uses synthetic data and does not sign in or install modules.

> **Warning:** `Initialize-AuditTestTenant.ps1` changes the connected tenant, including tenant-wide settings. Run it only in a dedicated test or demo tenant.

The test tooling proves that the audit detects what it should. Three steps make up the cycle:

1. `Initialize-AuditTestTenant.ps1` creates known-bad test fixtures and writes the expected results.
2. `Invoke-PrivilegedAccessAudit.ps1` runs against the test tenant.
3. `Test-AuditReport.ps1` checks the workbook against the expected results.

To test module installation handling without installing modules or connecting to a tenant, run `pwsh -NoProfile -File .\tests\ModuleInstallation.Tests.ps1`.

### Populate a test tenant

```powershell
pwsh -NoProfile -File .\Initialize-AuditTestTenant.ps1 -ExcludeUpn '<admin-upn>' -SubscriptionId '<test-subscription-id>'
```

The script creates or updates users and groups, assigns Entra roles, changes PIM policy settings, and writes expected validation results. Supplying `-SubscriptionId` also enables Azure role assignments and creates an Azure resource group. Review the parameters and the configuration variables near the top of the script before you run it.

Missing Graph modules, and Azure modules when a subscription is used, are installed automatically for the current user. A cleanup preview with `-WhatIf` does not install modules; if any are missing, the script prints installation commands and stops.

The script needs more extensive write permissions, including permissions to manage users, groups, role assignments and PIM policies. The signed-in account must have Privileged Role Administrator active for Entra role assignment requests. Azure Owner or User Access Administrator is needed only for the Azure test cases. Some test cases need PIM licensing (Entra ID P2).

The script displays the connected tenant name, default domain and tenant ID. It then requires `Y` before it makes tenant changes.

A confirmed run creates or updates `test-tenant.state.json` beside the script. The file records:

- managed fixture IDs
- successful changes
- the subscription ID, when supplied
- original values for reversible settings

If no state file exists, exact-name fixtures already present in the test tenant are adopted into the ledger. Keep the file until cleanup completes. It is excluded from Git because it contains tenant-specific data. A `populate.state.json` file from an earlier version is renamed automatically.

`-SubscriptionId` is optional for setup. Supply it to run the Azure test cases. Without it, the script skips the following:

- Azure-only group fixtures
- Azure module loading and sign-in
- resource and role setup
- Azure validation checks

Other options:

- `-Location` (default `australiaeast`) sets the resource-group region.
- `-GuestUpn` (optional) accepts an existing guest's resource-tenant UPN or email address. Without it, the guest-admin check is optional.
- Eligible and active test assignments use the `$EligibleDuration` (default `P180D`) and `$ActiveDuration` (default `P90D`) configuration variables. On rerun, assignments that end within `$RenewWithinDays` (default 14) are extended.
- `$ExpectedResultsPath` sets the expected-results JSON path. It defaults to `audit-test.expected.json` beside the script.

The script prints a step summary and exits with code 1 if any step failed.

`audit-test.expected.json` is a validation specification. It contains the expected report command and per-sheet checks, and `Test-AuditReport.ps1` reads it when checking a workbook. It is not a cleanup ledger, so it is separate from the state file.

#### Tenant-wide changes

The script changes the tenant-wide PIM policy of `$Tier0TestRole`. The default is `Intune Administrator`, a real role. The changes are:

- maximum activation (`$RoleMaxActivation`)
- MFA, justification and ticketing on activation
- assignment expiry
- approval by the account that runs the script

PIM-for-Groups policies use `$GroupMaxActivation`. The first stateful run snapshots each policy rule before changing it, and cleanup restores that snapshot. These configuration values are not command-line parameters.

By default (`$ConfigureCis = $true`), the script also applies CIS Microsoft 365 Foundations Benchmark v7.0.0 settings to the tenant:

- Conditional Access policies (5.2.2.x), named `<Prefix> CIS <control> - ...`.
- The allowed-countries named location (`$CisAllowedCountries`).
- Authentication methods (5.2.3.1, 5.2.3.5, 5.2.3.6, 5.2.3.7).
- Password protection and lockout (5.2.3.2, 5.2.3.8, 5.2.3.9).

Pass `-ExcludeUpn '<admin-upn>'` on each run. That account is excluded from the CIS Conditional Access policies (5.3.x). If the account is missing, the script stops before it makes any change.

The CIS Conditional Access policies apply to the test scope group unless `$CisCaTargetAllUsers` is `$true`. Authentication-method and password-protection settings are tenant-wide. The script captures each prior value before it records the change, and `-Cleanup` restores it.

These changes need three extra delegated scopes, with admin consent: `Policy.ReadWrite.ConditionalAccess`, `Policy.ReadWrite.AuthenticationMethod` and `Directory.ReadWrite.All`.

Some controls are not automated: 5.2.2.14 (needs IP ranges), 5.2.3.3 (on-premises), 5.2.3.4 (review only) and 5.2.3.10. Control 5.2.2.11 is skipped when the Microsoft Intune Enrollment service principal is not provisioned in the tenant.

### Run and validate the audit

Populate prints the exact report command. It uses the test group prefix, a test break-glass account that deliberately does not exist, and the test service-account prefix:

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 -NamingPrefix 'PIM Report Test' -BreakGlassUpn 'pimreporttestbreakglass@<default-domain>' -ServiceAccountPrefix 'svc'
pwsh -NoProfile -File .\Test-AuditReport.ps1
```

The validator reads the newest `PrivilegedAccessAudit_*.xlsx` unless `-WorkbookPath` is given. It prints PASS, FAIL or WARN per check and exits with code 1 if any check fails. It is read-only and needs no sign-in.

The test setup includes a one-time manual Microsoft Entra entitlement-management step for the access-package scenario. The populate script prints the steps. The matching check is optional and reports WARN until the step is done.

### Remove the test objects

```powershell
pwsh -NoProfile -File .\Initialize-AuditTestTenant.ps1 -Cleanup -WhatIf
pwsh -NoProfile -File .\Initialize-AuditTestTenant.ps1 -Cleanup
```

Cleanup reads the tenant, subscription, object IDs and successful changes from `test-tenant.state.json`. It reverses the entries newest-first and saves progress after each reversal, so a failed cleanup can be retried. Each successful reversal removes its entry. After full success, the file keeps only `schemaVersion`, `tenantId`, `tenantName` and `defaultDomain`.

- `-WhatIf` lists the plan without changing the tenant or the state file.
- `-SubscriptionId` is not required: cleanup uses the subscription saved in the state file and signs in to it automatically. A supplied value must match the saved one.
- Set `$Force = $true` in the configuration block to skip the `ShouldProcess` prompt. The demo-tenant confirmation still appears.
- To delete only the legacy `<Prefix> Entra Active` and `<Prefix> Entra Eligible` groups, set `$RemoveObsolete = $true` and run the script without `-Cleanup`. Use `-WhatIf` to preview the deletions. This setting does not add those groups to state-based `-Cleanup`.

Cleanup's reference preflight requests `Policy.Read.All` and `EntitlementManagement.Read.All`. Cleanup stops before making changes in any of these cases:

- A tracked object is referenced by Conditional Access or an entitlement-management catalog. Remove the manual access package first.
- The test resource group contains resources.

`test-tenant.state.json` is required: cleanup will not fall back to deleting objects by name.

### Code quality

All scripts must parse cleanly and have no PSScriptAnalyzer findings with the repository settings:

```powershell
Invoke-ScriptAnalyzer -Path . -Settings .\PSScriptAnalyzerSettings.psd1
```

## Repository contents

| File | Purpose |
|---|---|
| `Invoke-PrivilegedAccessAudit.ps1` | The audit. Collects tenant data and writes the workbook. |
| `Initialize-AuditTestTenant.ps1` | Creates and removes test fixtures in a dedicated test tenant. **Changes the tenant.** |
| `Test-AuditReport.ps1` | Checks a workbook against `audit-test.expected.json`. |
| `FINDINGS.md` | Reference for every check ID on the Findings sheet. |
| `FRAMEWORK-MAPPING.md` | Coverage of CIS, Zero Trust Assessment, Maester and CISA SCuBA tests. |
| `PLAN.md` | Development plan: remaining work and working rules. |
| `Role-Assignable_Groups_and_PIM_for_Groups.md` | Reference: role-assignable groups compared with PIM for Groups, and implementation patterns. |
| `CHANGELOG.md` | Version history. |
| `PSScriptAnalyzerSettings.psd1` | Analyzer settings. |

## Disclaimer

This project is not affiliated with or endorsed by Microsoft, CIS (Center for Internet Security) or CISA. Framework references are control IDs only. Get the CIS Benchmark itself from [CIS](https://www.cisecurity.org/benchmark/microsoft_365).

The findings support an expert review; they do not replace one. Verify each finding before you change production configuration. The software is provided as is, without warranty; see [LICENSE](LICENSE).

## Licence

[MIT](LICENSE). Third-party code is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
