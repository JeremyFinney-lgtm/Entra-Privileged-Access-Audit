# Entra Privileged Access Audit: development plan

Current versions: `Invoke-PrivilegedAccessAudit.ps1` v16.60, `Initialize-AuditTestTenant.ps1` v4.9, `Test-AuditReport.ps1` v1.3. Release history is in [CHANGELOG.md](CHANGELOG.md). Check IDs are in [FINDINGS.md](FINDINGS.md) and framework coverage in [FRAMEWORK-MAPPING.md](FRAMEWORK-MAPPING.md).

Status key: **Planned** (agreed, not started); **Decision pending** (needs the maintainer's go-ahead, usually because it changes real tenant objects or needs a new consent prompt).

## Remaining work

### Report and test tenant

| ID | Item | Status |
|---|---|---|
| A5 | Report: make `ca-offline-export.json` opt-in with an `-ExportConditionalAccess` switch. It holds full CA policies, referenced users, groups and service principals, and is written by default today. Also name the external script that reads it, or remove "Another script reads this file" from the README and CHANGELOG. | Planned |
| E1 | Test tenant: safer defaults for a public audience. `$ConfigureCis` is on by default and changes tenant-wide authentication methods, password protection and lockout, and creates enabled CA policies. Make it opt-in (`-ApplyCisBaseline`), and turn `$Force`, `$RemoveObsolete`, `$ConfigureCis` and `$CisCaTargetAllUsers` into parameters so users never edit the script. Consider refusing to run on a tenant with more than *N* users unless an explicit switch is passed. | Planned |
| H1 | Report: hide Excel columns that have no data in any row, on every sheet. | Planned |
| H2 | Report: `ADMIN-LICENSED` checks whether the Exchange service plan is enabled for the user, as Maester does. Confirm the Maester method first. | Planned |
| R29 | Report: access reviews for privileged roles (CIS 5.3.3; ZTA 21855). See the spec below. | Decision pending: new scope `AccessReview.Read.All` (new consent prompt); needs Entra ID P2 or ID Governance |
| SP-INACTIVE | Report: `SP-PRIVILEGED-INACTIVE` from service principal sign-in activity (ZTA 21770, 21771; MT.1079). See the spec below. | Planned |
| R28 seed | Test tenant: explicit notification recipient on `-Tier0TestRole`. | Decision pending: changes the real `Intune Administrator` policy again |
| R13 seed | Test tenant: a test workload identity. | Decision pending: creates an app registration and a service principal |
| P8 seed | Test tenant: authentication context on `-Tier0TestRole`. | Decision pending: changes the real `Intune Administrator` policy |

### Repository and release

| ID | Item | Status |
|---|---|---|
| REL1 | Confirm you have the right to publish the code under MIT (for example, employer approval if any of it was work product). | Planned, before going public |
| REL2 | Review `Role-Assignable_Groups_and_PIM_for_Groups.md`: confirm you wrote it, and that it is not client deliverable material. | Planned, before going public |
| REL3 | `CHANGELOG.md`: rewrite internal phase names ("Phase 7", "(R13)", "(R24)", "P4") in user-facing terms. | Planned |
| REL4 | Make the repository public, then enable private vulnerability reporting (Settings > Security), which `SECURITY.md` relies on. | Planned, last step |
| D2 | README: add a sample of the Findings sheet (a redacted screenshot from the test tenant, or a table). | Planned |
| E6-CI | GitHub Actions workflow that parses all scripts and runs PSScriptAnalyzer with `PSScriptAnalyzerSettings.psd1` on every push and pull request. Needs no tenant. | Planned |
| E6-TEST | Pester unit tests for pure helpers (`Get-PropertyValue`, `Get-UserGroupColumns`, the finding-reference lookup), using Graph SDK, REST hashtable and ARM object shapes. | Planned |
| E6-MOD | Split `Invoke-PrivilegedAccessAudit.ps1` (about 3,800 lines) into a module layout, for example `src/Collectors`, `src/Checks`, `src/Export`. | Planned, not blocking |
| B4 | `PLAN.md` is tracked, so it becomes public with REL4 unless it is removed first. Decide before REL4: keep it public as-is, or move the working rules to `CONTRIBUTING.md` or `.github/copilot-instructions.md` and drop `PLAN.md` from the repository. Optionally move the Markdown docs into `docs/`. | Decision pending, before REL4 |
| F-ISSUES | Issue templates with a reminder to redact tenant data and never attach reports or `ca-offline-export.json`. | Planned, optional |

## Specs for the pending items

- **R29 Access reviews for privileged roles** (CIS 5.3.3; ZTA 21855):
  - New scope `AccessReview.Read.All`. Confirm it in the permissions reference first; adding it triggers a new consent prompt. On 403 or a licence error, the column reads `Unknown` and no findings are raised.
  - Read `GET /v1.0/identityGovernance/accessReviews/definitions` and match definitions whose `scope.resourceScopes[].query` contains `/roleDefinitions/<role id>`. New `Access review` column on PIM Role Configurations: name, recurrence and status, or `None`.
  - `ROLE-NO-ACCESS-REVIEW` (Medium) for roles that have members but no active review recurring monthly or more often. Roles checked: the six in CIS 5.3.3 (Global Administrator, Privileged Role Administrator, Exchange Administrator, SharePoint Administrator, Teams Administrator and Security Administrator) and the other Tier 0 roles.
  - No seed: reviews need a Governance licence and send email. Test: the column exists.
- **`SP-PRIVILEGED-INACTIVE`** (Medium; ZTA 21770, 21771; MT.1079): a privileged service principal with no sign-in for 90 days, from `beta/reports/servicePrincipalSignInActivities` (`AuditLog.Read.All`, already held). Add a `Last sign-in` column to the Workload Identities sheet.
- **R28 seed:** make the signed-in account the explicit recipient on `Notification_Admin_EndUser_Assignment` of `-Tier0TestRole` only. `TIER0-PIM-NOTIFICATIONS` for that role then names exactly the other two rules; change the `finding-tier0-notifications` check to match.
- **R13 seed:** `"$Prefix Workload Identity"` with no credentials, Reader on the test resource group and Directory Readers (Tier 3, so it shows on the sheet without a finding). Add a `workload-identity-row` check, and add the app registration to `-Cleanup` (deleting it also removes its service principal).
- **P8 seed:** only if an authentication context class reference already exists (never create one), require it on `-Tier0TestRole` activation (`AuthenticationContext_EndUser_Assignment`). Add an optional check on the `Authentication Context` column.

## Known gaps in testing

- Test-tenant cleanup with `-SubscriptionId`, and `$RemoveObsolete`, have not been tested live.
- Report app sign-in (`-ClientId`, `-TenantId`, `-CertificateThumbprint`) is mock-tested only.
- The CA offline export is mock-tested only.
- No workload identity is seeded (R13), so the `SP-*` findings are checked by mock tests and by real apps in the tenant only.
- The `Pattern 3 - Azure PIM Members` test group has a test user as both a permanent and a PIM-eligible member, so it also raises `PIMGROUP-PERMANENT-MEMBERS`.

## Constraints learned

- Run each script in a new `pwsh -NoProfile` process. Graph 2.41.0+ isolates its sign-in dependencies from Az and ImportExcel, but the scripts still refuse sessions with preloaded conflicting sign-in libraries (for example, from ExchangeOnlineManagement).
- One invalid scope breaks sign-in for the whole script, and the sign-in window may report it as "User canceled" (`AADSTS70011`). `AuditLog.ReadWrite.All` does not exist.
- PIM `enabledRules` values are `MultiFactorAuthentication`, `Justification` and `Ticketing`. There is no `Expiration_EndUser_Eligibility` rule.
- Both Graph scripts pin all Microsoft.Graph modules to 2.41.2 and require PowerShell 7.6. Graph 2.41.0+ isolates its sign-in dependencies from other modules.
- The test-tenant script uses only `Invoke-MgGraphRequest`, not generated Graph cmdlets. The generated Microsoft.Graph 2.40 cmdlets failed intermittently on PowerShell 7.6 / .NET 10. REST error text is in `ErrorDetails.Message`.
- Groups used by CA policies are role-assignable on purpose, so they are not flagged as unused.
- Role-assignable groups cannot contain groups, so the nested-group test uses a parent group that is not role-assignable.
- The test-tenant script changes the tenant-wide PIM policy of `-Tier0TestRole` (default `Intune Administrator`, a real role). Cleanup never resets it, because resetting to defaults would weaken a real role.

## Working rules

- **Live test order:** `Initialize-AuditTestTenant.ps1 -SubscriptionId '<test-subscription-id>'`, then the report command it prints, then `Test-AuditReport.ps1`. The test-tenant script must end with no failed steps (exit 0). The validator reads the newest `PrivilegedAccessAudit_*.xlsx` and `audit-test.expected.json`.
- **Versioning:** bump `$ScriptVersion` in every changed script and add a line to `CHANGELOG.md`. The version is part of the default workbook name.
- **Analyzer:** `Invoke-ScriptAnalyzer -Path . -Settings .\PSScriptAnalyzerSettings.psd1` must report 0 findings. Do not add empty `catch` blocks.
- **Style:** OTBS (4-space indent, one statement per line, multi-line blocks). Keep `Set-StrictMode -Version Latest` safe: use `Get-PropertyValue` / `Get-Path` for Graph and ARM objects, wrap collections in `@()` before `.Count`, and do not add script-scope names that clash with `$script:findingRows` or `$script:findingKeys`.
- **Findings:** follow "Adding a check" in [FINDINGS.md](FINDINGS.md).
- **Test-tenant status lines:** print every tenant change through `Write-Status "<label>: <status>"` so it counts in the step summary. A status starting with `failed` fails the run.
- **Graph scopes:** add any new endpoint's delegated scope to `$RequiredGraphScopes` in the relevant script. Check that the name exists in the [Graph permissions reference](https://learn.microsoft.com/graph/permissions-reference), both as a delegated and as an application permission (the report's app sign-in checks the same names), and update the README. Add a `$BroaderGraphScopes` entry only when the broader permission covers every call that uses the scope.
- **Tests per change:** parse all three scripts with `[System.Management.Automation.Language.Parser]::ParseFile`; mock-test new helpers under StrictMode with Graph SDK, REST hashtable and ARM shapes; add `New-Check` entries in the test-tenant script for every new column or finding; run live and get 100% non-optional PASS.
- **Safety:** the test-tenant script only touches objects named with `$Prefix`, the test users, `$DynamicGroupName` and `$ResourceGroupName`. The existing exceptions are the `-Tier0TestRole` policy, the CIS tenant settings and the Reader assignments at the root management group and the subscription. Do not add more without the maintainer's agreement.
