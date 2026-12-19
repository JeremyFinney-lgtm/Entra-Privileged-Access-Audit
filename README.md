# Entra Privileged Access Audit

A read-only PowerShell audit of privileged access in Microsoft Entra ID, Microsoft 365 and Azure. It covers PIM, role-assignable groups, admin accounts, break-glass accounts, workload identities and Conditional Access. Results are exported to an Excel workbook, with findings mapped to the CIS Microsoft 365 Foundations Benchmark, Microsoft Zero Trust Assessment, Maester and CISA SCuBA.

> **The audit is read-only.** `Invoke-PrivilegedAccessAudit.ps1` requests only `*.Read*` Microsoft Graph permissions and Azure Reader access, and makes no changes to the tenant. The separate [development test workflow](development/README.md) does make changes.

## What it checks

| Area | Examples |
|---|---|
| Entra roles and PIM | Permanent active assignments to Tier 0 roles, activation controls (MFA, approval, justification, maximum duration), approvers, notifications, Global Administrator count, roles Microsoft marks as privileged |
| Groups | Unprotected Conditional Access and Tier 0 groups, role-assignable groups without PIM for Groups, permanent members of PIM-enabled groups, privileged group owners, nested groups, unused role-assignable groups |
| Admin accounts | Synced (not cloud-only) admins, privileged accounts without Entra ID P2, mailbox-enabled admin accounts, guests with privileged roles, inactive admins, admins excluded from Conditional Access, no MFA or no phishing-resistant method registered |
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

Run `Get-Help .\Invoke-PrivilegedAccessAudit.ps1 -Full` for the full help.

### Large tenants

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 -NamingPrefix 'PIM-' -PerformanceDiagnostics
```

The audit keeps the bulk user and sign-in query. It reads the authentication registration report once, reuses group memberships across Entra, Azure and Conditional Access, and requests managers and other memberships only for account worksheets. The Entra groups sheet still includes all matching prefix groups and their members.

The workload collector checks service principals with Entra roles, privileged Azure access or listed Graph permissions, plus Microsoft first-party credentials across the tenant. It normally requests credential metadata for these candidates only. For a dense workload population it can be cheaper to page the full collection and retain just the candidates. Without the offline export, the Conditional Access sheet looks up only referenced application and service principal names not already known.

With `-PerformanceDiagnostics`, compare phase duration, Graph and ARM calls, batch items, pages, retries, wait time, membership cache hits and misses, and process memory. Calls and latency are measured at the script's request wrappers; SDK-internal requests, retries and pages are not counted separately. Group processing time excludes shared network calls. The worksheet includes workbook assembly; the console also reports the final save. Check **Collection errors**, **Failed groups** and **Azure sweep error** in Summary before relying on the findings. An incomplete lookup is not evidence that no access exists. The script saves the marked-incomplete workbook before returning a non-zero exit status.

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
   - `Directory.Read.All` covers the user, group, application, service principal, organization and SKU reads; separate requests for `User.Read.All`, `Group.Read.All`, `Application.Read.All` and `Organization.Read.All` are not needed.
   - `Policy.Read.All` covers Conditional Access and is required for named-location reads in the standard run. `Policy.Read.ConditionalAccess` alone is insufficient for the complete Conditional Access worksheet, so the script does not request it separately.
   - `RoleManagement.Read.Directory` covers directory-role definitions, assignments and policies. `RoleManagement.Read.All` can replace it because it includes all RBAC providers.
   - Directory-role scopes do not cover PIM for Groups. `RoleManagementPolicy.Read.AzureADGroup`, `PrivilegedEligibilitySchedule.Read.AzureADGroup` and `PrivilegedAssignmentSchedule.Read.AzureADGroup` are separate requirements for group policy, eligible membership and active membership.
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
| Entra groups, Azure groups | Role-granting and prefix groups, management protection findings, owners and PIM for Groups status |
| Azure Role Policies | PIM for Azure policy of privileged roles at each management group and subscription |
| Workload Identities | Privileged service principals, their last sign-in, credentials and owners |
| No MFA | Accounts without MFA registered |
| Conditional Access | One row per policy |
| Performance | Optional phase timing, collection and retry statistics (`-PerformanceDiagnostics`) |
| Long values | Only when a value exceeds Excel's 32,767-character cell limit. The original cell points here. Join the text parts in part-number order for the specified sheet, row and column. |

Columns with no values in any data row are hidden on every worksheet. Unhide them in Excel if a fixed-width column view is needed.

**Upgrade from v16.60:** Add `-ExportConditionalAccess` to any automation that consumes `ca-offline-export.json`. Without the switch the audit neither writes nor removes an existing JSON file. The Conditional Access worksheet is always included. The optional export preserves the Graph PowerShell object format for policies, named locations, service principals, referenced users, groups and roles, authentication strengths and subscribed SKUs.

> **Both files are sensitive.** They describe your tenant's privileged access and its weaknesses. Store them securely and never commit them; `.gitignore` excludes them. See [SECURITY.md](SECURITY.md).

Default workbook names are collision-safe within the output minute. Workbook and Conditional Access JSON output are published from temporary files so an interrupted write does not replace the previous complete file.

## References and attribution

- [Securing identities in the Microsoft cloud](https://security.googlecloudcommunity.com/community-blog-42/whitepaper-securing-identities-in-the-microsoft-cloud-6077)
- [Abusing Intune permissions in Entra ID environments](https://cloud.google.com/blog/topics/threat-intelligence/abusing-intune-permissions-entra-id-environments)
- [Microsoft incident response lessons on cloud identity compromise](https://www.microsoft.com/en-us/security/blog/2023/12/05/microsoft-incident-response-lessons-on-preventing-cloud-identity-compromise/)
- [CISA ScubaGear Entra ID baseline](https://github.com/cisagov/ScubaGear/blob/main/PowerShell/ScubaGear/baselines/aad.md)
- [Managing privileged roles in Entra ID: a pragmatic approach](https://www.trustedsec.com/blog/managing-privileged-roles-in-microsoft-entra-id-a-pragmatic-approach)
- [MITRE ATT&CK T1098: Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- [ConditionalAccessDocumentation](https://github.com/nicolonsky/ConditionalAccessDocumentation), adapted for Conditional Access worksheet logic under the MIT license; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)

## Development and testing

The test initializer, validator, offline tests, expected results and full workflow documentation are in [development/](development/README.md). The initializer changes tenant data and must only run in a dedicated tenant.

```powershell
pwsh -NoProfile -File .\development\ModuleInstallation.Tests.ps1
pwsh -NoProfile -File .\development\AuditPerformance.Tests.ps1
```

## Repository contents

| File | Purpose |
|---|---|
| `Invoke-PrivilegedAccessAudit.ps1` | The audit. Collects tenant data and writes the workbook. |
| `development/Initialize-AuditTestTenant.ps1` | Creates and removes test fixtures in a dedicated test tenant. **Changes the tenant.** |
| `development/Test-AuditReport.ps1` | Checks a workbook against `development/audit-test.expected.json`. |
| `development/AuditPerformance.Tests.ps1` | Offline collectors, paging, retry and workbook writer test with mocked Graph/Azure. |
| `development/ModuleInstallation.Tests.ps1` | Verifies Graph/Az module pinning and fail-before-sign-in behavior. |
| `development/README.md` | Test-tenant setup, safety, cleanup and validation workflow. |
| `FINDINGS.md` | Reference for every check ID on the Findings sheet. |
| `FRAMEWORK-MAPPING.md` | Coverage of CIS, Zero Trust Assessment, Maester and CISA SCuBA tests. |
| `development/PLAN.md` | Development plan: remaining work and working rules. |
| `Role-Assignable_Groups_and_PIM_for_Groups.md` | Reference: role-assignable groups compared with PIM for Groups, and implementation patterns. |
| `CHANGELOG.md` | Version history. |
| `PSScriptAnalyzerSettings.psd1` | Analyzer settings. |

## Disclaimer

This project is not affiliated with or endorsed by Microsoft, CIS (Center for Internet Security) or CISA. Framework references are control IDs only. Get the CIS Benchmark itself from [CIS](https://www.cisecurity.org/benchmark/microsoft_365).

The findings support an expert review; they do not replace one. Verify each finding before you change production configuration. The software is provided as is, without warranty; see [LICENSE](LICENSE).

## Licence

[MIT](LICENSE). Third-party code is listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
