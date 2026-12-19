# Entra Privileged Access Audit: development plan

Current versions: `Invoke-PrivilegedAccessAudit.ps1` v16.68, `development/Initialize-AuditTestTenant.ps1` v4.13, `development/Test-AuditReport.ps1` v1.5. Release history is in [CHANGELOG.md](../CHANGELOG.md). Check IDs are in [FINDINGS.md](../FINDINGS.md) and framework coverage in [FRAMEWORK-MAPPING.md](../FRAMEWORK-MAPPING.md).

Status key: **Planned** (agreed, not started); **Decision pending** (needs the maintainer's go-ahead, usually because it changes real tenant objects or needs a new consent prompt).

## Remaining work

### Report and test tenant

| ID | Item | Status |
|---|---|---|
| R29 | Report: access reviews for privileged roles (CIS 5.3.3; ZTA 21855). See the spec below. | Decision pending: new scope `AccessReview.Read.All` (new consent prompt); needs Entra ID P2 or ID Governance |
| G1 | Report: protect groups that can request an access package that grants Tier 0 access. | Planned |
| G2 | Report: protect groups that can approve an access-package request that grants Tier 0 access. | Planned |
| G3 | Report: protect groups that can approve activation of a Tier 0 Entra or Azure PIM role. | Planned |
| R28 seed | Test tenant: explicit notification recipient on `-Tier0TestRole`. | Decision pending: changes the real `Intune Administrator` policy again |
| R13 seed | Test tenant: a test workload identity. | Decision pending: creates an app registration and a service principal |
| P8 seed | Test tenant: authentication context on `-Tier0TestRole`. | Decision pending: changes the real `Intune Administrator` policy |

## Specs for the pending items

- **R29 Access reviews for privileged roles** (CIS 5.3.3; ZTA 21855):
  - New scope `AccessReview.Read.All`. Confirm it in the permissions reference first; adding it triggers a new consent prompt. On 403 or a licence error, the column reads `Unknown` and no findings are raised.
  - Read `GET /v1.0/identityGovernance/accessReviews/definitions` and match definitions whose `scope.resourceScopes[].query` contains `/roleDefinitions/<role id>`. New `Access review` column on PIM Role Configurations: name, recurrence and status, or `None`.
  - `ROLE-NO-ACCESS-REVIEW` (Medium) for roles that have members but no active review recurring monthly or more often. Roles checked: the six in CIS 5.3.3 (Global Administrator, Privileged Role Administrator, Exchange Administrator, SharePoint Administrator, Teams Administrator and Security Administrator) and the other Tier 0 roles.
  - No seed: reviews need a Governance licence and send email. Test: the column exists.
- **G1 Access-package requestors:** for each access package that can grant a group or app access path mapped to Entra or Azure Tier 0, identify group-based requestor scopes in its assignment policies. Require every requestor group to be role-assignable or RMAU-protected. Do not report user or tenant-wide requestor scopes through this group check.
- **G2 Access-package approvers:** for the same Tier 0-granting access packages, identify group principals configured as approvers at every approval stage. Require every approver group to be role-assignable or RMAU-protected.
- **G3 PIM approval groups:** for Tier 0 Entra and Azure role policies, inspect every approval rule and its group principals. Require each approval group to be role-assignable or RMAU-protected. A direct user approver remains outside this group-protection check.
- **R28 seed:** make the signed-in account the explicit recipient on `Notification_Admin_EndUser_Assignment` of `-Tier0TestRole` only. `TIER0-PIM-NOTIFICATIONS` for that role then names exactly the other two rules; change the `finding-tier0-notifications` check to match.
- **R13 seed:** `"$Prefix Workload Identity"` with no credentials, Reader on the test resource group and Directory Readers (Tier 3, so it shows on the sheet without a finding). Add a `workload-identity-row` check, and add the app registration to `-Cleanup` (deleting it also removes its service principal).
- **P8 seed:** only if an authentication context class reference already exists (never create one), require it on `-Tier0TestRole` activation (`AuthenticationContext_EndUser_Assignment`). Add an optional check on the `Authentication Context` column.

## Constraints learned

- Run each script in a new `pwsh -NoProfile` process. Graph 2.41.0+ isolates its sign-in dependencies from Az and ImportExcel, but the scripts still refuse sessions with preloaded conflicting sign-in libraries (for example, from ExchangeOnlineManagement).
- One invalid scope breaks sign-in for the whole script, and the sign-in window may report it as "User canceled" (`AADSTS70011`). `AuditLog.ReadWrite.All` does not exist.
- PIM `enabledRules` values are `MultiFactorAuthentication`, `Justification` and `Ticketing`. There is no `Expiration_EndUser_Eligibility` rule.
- Both Graph scripts pin all Microsoft.Graph modules to 2.41.2 and require PowerShell 7.6. Graph 2.41.0+ isolates its sign-in dependencies from other modules.
- The development test-tenant script uses only `Invoke-MgGraphRequest`, not generated Graph cmdlets. The generated Microsoft.Graph 2.40 cmdlets failed intermittently on PowerShell 7.6 / .NET 10. REST error text is in `ErrorDetails.Message`.
- Groups used by CA policies are role-assignable on purpose, so they are not flagged as unused.
- Role-assignable groups cannot contain groups, so the nested-group test uses a parent group that is not role-assignable.
- The development test-tenant script changes the tenant-wide PIM policy of `-Tier0TestRole` (default `Intune Administrator`, a real role). Cleanup never resets it, because resetting to defaults would weaken a real role.

## Working rules

- **Live test order:** `.\development\Initialize-AuditTestTenant.ps1 -SubscriptionId '<test-subscription-id>'`, then the report command it prints, then `.\development\Test-AuditReport.ps1`. The development test-tenant script must end with no failed steps (exit 0). The validator reads the newest `PrivilegedAccessAudit_*.xlsx` and `development/audit-test.expected.json`.
- **Versioning:** bump `$ScriptVersion` in every changed script and add a line to `CHANGELOG.md`. The version is part of the default workbook name.
- **Analyzer:** `Invoke-ScriptAnalyzer -Path . -Settings .\PSScriptAnalyzerSettings.psd1` must report 0 findings. Do not add empty `catch` blocks.
- **Style:** OTBS (4-space indent, one statement per line, multi-line blocks). Keep `Set-StrictMode -Version Latest` safe: use `Get-PropertyValue` / `Get-Path` for Graph and ARM objects, wrap collections in `@()` before `.Count`, and do not add script-scope names that clash with `$script:findingRows` or `$script:findingKeys`.
- **Findings:** follow "Adding a check" in [FINDINGS.md](../FINDINGS.md).
- **Test-tenant status lines:** print every tenant change through `Write-Status "<label>: <status>"` so it counts in the step summary. A status starting with `failed` fails the run.
- **Graph scopes:** add any new endpoint's delegated scope to `$RequiredGraphScopes` in the relevant script. Check that the name exists in the [Graph permissions reference](https://learn.microsoft.com/graph/permissions-reference), both as a delegated and as an application permission (the report's app sign-in checks the same names), and update the README. Add a `$BroaderGraphScopes` entry only when the broader permission covers every call that uses the scope.
- **Tests per change:** parse all three scripts with `[System.Management.Automation.Language.Parser]::ParseFile`; mock-test new helpers under StrictMode with Graph SDK, REST hashtable and ARM shapes; add `New-Check` entries in the development test-tenant script for every new column or finding; run live and get 100% non-optional PASS.
- **Safety:** the development test-tenant script only touches objects named with `$Prefix`, the test users, `$DynamicGroupName` and `$ResourceGroupName`. The existing exceptions are the `-Tier0TestRole` policy, the CIS tenant settings and the Reader assignments at the root management group and the subscription. Do not add more without the maintainer's agreement.
