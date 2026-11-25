# Entra Privileged Access Audit: development plan and status

Scope: `Invoke-PrivilegedAccessAudit.ps1` (audit of Entra and Azure admin best practice), `Initialize-AuditTestTenant.ps1` (idempotent test configuration that proves the report works) and `Test-AuditReport.ps1` (checks the workbook against the expected results).

Current versions: `Invoke-PrivilegedAccessAudit.ps1` v16.60, `Initialize-AuditTestTenant.ps1` v4.9, `Test-AuditReport.ps1` v1.3.

Status key: **Done**; **Planned** (agreed, not started); **Proposed** (from the framework mapping on 2026-09-30; confirm with the user before implementing); **Decision pending** (skipped until the user decides).

## Completed work


### Constraints learned

- Run each script in a new `pwsh -NoProfile` process. Az.Accounts, ExchangeOnlineManagement and similar modules load their own `msalruntime.dll`, and `Connect-MgGraph` then fails with `Entry point was not found`. Both scripts refuse to start in that state.
- One invalid scope breaks sign-in for the whole script, and the sign-in window may report it as "User canceled". (`AuditLog.ReadWrite.All` does not exist.)
- PIM `enabledRules` values are `MultiFactorAuthentication`, `Justification` and `Ticketing`. There is no `Expiration_EndUser_Eligibility` rule.
- The generated Microsoft.Graph 2.40 cmdlets fail intermittently on PowerShell 7.6 / .NET 10, so populate uses only `Invoke-MgGraphRequest`. REST error text is in `ErrorDetails.Message`.
- Findings are stored in `$script:findingRows` and `$script:findingKeys`. A script-scope `$findings` variable once overwrote them.
- Groups used by CA policies are role-assignable on purpose, so they are not flagged as unused.
- Role-assignable groups cannot contain groups, so the nested-group test uses a parent group that is not role-assignable.
- Populate changes the tenant-wide PIM policy of `-Tier0TestRole` (default `Intune Administrator`, a real role): PT2H maximum activation, MFA, justification, ticketing, required expiration, and approval by the signed-in account.

### Known gaps in the test set

- State-ledger `-Cleanup` was live-tested on 2026-10-06 without `-SubscriptionId`: a full v4.6 populate cycle was reversed completely and no temporary files remained. Azure-subscription cleanup and `$RemoveObsolete` remain untested live.
- Report app sign-in (`-ClientId`, `-TenantId`, `-CertificateThumbprint`) is mock-tested only; it needs an app registration with a certificate and the Graph application permissions listed in the README.
- The CA offline export (v16.59) is mock-tested only. On the first live run, compare `ca-offline-export.json` with the output of the original snippet.
- No workload identity is seeded, so the `SP-*` findings are checked by mock tests and by real apps in the tenant, not by test objects.
- `Pattern 3 - Azure PIM Members` has test user 3 as both a permanent and a PIM-eligible member, so it also raises `PIMGROUP-PERMANENT-MEMBERS`. This was outside the P4 scope and is left as is.

## Finding check IDs (R18)

| CheckId | Severity | Raised when |
|---|---|---|
| ENTRA-GROUP-ACTIVE-NO-PIMGROUPS | Critical / High / Medium | A group has an active Entra role and PIM for Groups is off. |
| ENTRA-USER-DIRECT-ACTIVE | Critical / High / Medium | A user is directly active in an Entra role (Tier 3 roles, service accounts and break-glass Global Administrators excluded). |
| PIMGROUP-PERMANENT-MEMBERS | High | A PIM-enabled group that grants a role has permanent members. |
| AZ-GROUP-PERMANENT-ROLE | High (privileged) / Low | A group holds a permanent (non-PIM) Azure role. |
| AZ-GROUP-PRIVILEGED-ROLE | Medium | A privileged Azure role is granted through a group. |
| AZ-GROUP-STANDING-MEMBERS | High (privileged) / Medium | PIM for Groups is off and the group holds permanent or active Azure access. |
| AZ-GROUP-ENTRA-AND-AZURE | Medium | A role-assignable group grants both Entra and Azure roles. |
| AZ-USER-DIRECT-PERMANENT | High (privileged) / Low | A user holds a permanent direct Azure role. |
| TIER0-PIM-MFA | High | A Tier 0 role does not require MFA on activation. |
| TIER0-PIM-JUSTIFICATION | High | A Tier 0 role does not require activation justification. |
| TIER0-PIM-TICKETING | Medium | A Tier 0 role does not require ticket information on activation. |
| TIER0-PIM-PERMANENT-ELIGIBLE | High | Tier 0 role policy allows permanent eligible assignments. |
| TIER0-PIM-PERMANENT-ACTIVE | Critical | Tier 0 role policy allows permanent active assignments. |
| ADMIN-NO-MFA | High | A privileged account is not MFA capable. |
| ADMIN-DISABLED | Medium | A disabled account still holds privileged access. |
| ADMIN-INACTIVE | Medium | An enabled privileged account has not signed in within the inactivity threshold (break-glass accounts exempt). |
| ADMIN-GUEST | High (Tier 0) / Medium | A guest or external (`#EXT#`) account holds an Entra role or a privileged Azure role. |
| ADMIN-CA-EXCLUDED | High | A privileged account is excluded from at least one enabled CA policy (break-glass accounts exempt). |
| ADMIN-LICENSED | Low / Info | A privileged account has a licence with an enabled mailbox or productivity service plan (service and break-glass accounts exempt). Info when all of its privileged access is eligible. |
| ADMIN-SYNCED | High (Tier 0) / Medium | An on-premises synced account holds an Entra role. |
| ADMIN-BREAKGLASS-MISSING | Medium | A `-BreakGlassUpn` account was not found, or is disabled. |
| ADMIN-BREAKGLASS-NOT-EXCLUDED | Medium | Enabled CA policies apply to a break-glass account without excluding it. |
| GROUP-ROLEASSIGNABLE-UNUSED | Low | A role-assignable group holds no Entra or Azure role, and no CA policy references it. |
| AZ-GROUP-NOT-ROLEASSIGNABLE | Medium | A group grants a privileged Azure role but is not role-assignable. |
| GROUP-PRIVILEGED-OWNER | High / Medium | A role-granting group has owners or PIM-eligible owners. High if any owner is not Tier 0. |
| AZ-PIM-POLICY-MFA | High | The PIM for Azure policy for an Azure Tier 0 role at a management group or subscription does not require MFA on activation. |
| AZ-PIM-POLICY-APPROVAL | Medium | The PIM for Azure policy for an Azure Tier 0 role does not require approval. |
| AZ-PIM-POLICY-PERMANENT-ACTIVE | High | The PIM for Azure policy (Owner, UAA, RBAC Administrator, Contributor) permits permanent active assignments. |
| AZ-TIER0-STANDING | Critical | A user (directly) or a group without PIM for Groups holds permanent or admin-assigned active Azure Tier 0 access. |
| AZ-ROOT-ELEVATED | Critical | User Access Administrator is assigned at the root scope (`/`). |
| ADMIN-BREAKGLASS-CONFIG | Medium | A break-glass account is synced, licensed, not an active Global Administrator, or not on an `*.onmicrosoft.com` domain. |
| ADMIN-BREAKGLASS-COUNT | Medium | `-BreakGlassUpn` is supplied and fewer than two of its accounts exist and are enabled. |
| ENTRA-GA-COUNT | Medium | Fewer than 2 or more than 4 distinct users hold Global Administrator, by any path. |
| TIER0-PIM-APPROVAL | Medium | Global Administrator or Privileged Role Administrator activation needs no approval, or has no approver. |
| TIER0-PIM-NOTIFICATIONS | Medium | A Tier 0 role's admin notification rules are off or have no explicit recipient. |
| GROUP-NESTED | High (Tier 0) / Medium | A role-granting group contains groups. |
| ROLE-TIER-UNCLASSIFIED | Info | Microsoft marks a role as privileged (`isPrivileged`), but the report puts it in Tier 3. |
| ADMIN-NO-PHISHING-RESISTANT | High (Entra or Azure Tier 0) / Medium | A privileged account has no passkey, FIDO2 key or Windows Hello for Business registered. Not raised with `ADMIN-NO-MFA`, or for guests, service accounts and disabled accounts. |
| SP-ENTRA-ROLE | Critical (permanent active Tier 0) / High (other Tier 0, or permanent active Tier 1–2) / Medium | A service principal holds a Tier 0–2 Entra role, directly or through a role-assignable group. |
| SP-AZURE-TIER0 | High | A service principal holds Azure Tier 0 access. |
| SP-GRAPH-TIER0 | Critical | A service principal has a Graph application permission with a direct path to Global Administrator. |
| SP-GRAPH-HIGH-RISK | High (indirect path) / Medium (all mail or files) | A service principal has another listed Graph application permission. |
| SP-PRIVILEGED-SECRET | High | A privileged service principal has an unexpired client secret on the app or the service principal. |
| SP-CREDENTIAL-LONG-LIVED | Medium | A privileged service principal has an unexpired credential valid for more than 180 days. |
| SP-FIRSTPARTY-CREDENTIAL | High | A Microsoft first-party service principal has unexpired credentials (checked across every service principal). |
| SP-PRIVILEGED-OWNER | High (guest or not Tier 0) / Medium | A privileged app registration or service principal has owners. |
| SP-CREDENTIAL-EXPIRED | Info | Expired credentials remain on a listed service principal. |

First-party service principals raise only `SP-FIRSTPARTY-CREDENTIAL`. Managed identities raise no credential findings (Azure issues and rotates them). A SAML token-signing certificate set is not counted as a credential.

## Framework mapping: ZTA, Maester and CIS v7

Sources, read on 2026-09-30:

- Zero Trust Assessment (ZTA): test titles from `TestMeta.json` in module v2.6.0. The GitHub repository was archived on 2026-09-17; the test IDs have not changed.
- Maester: [maester.dev/docs/next/tests](https://maester.dev/docs/next/tests/) (2.2.1-preview). This includes the CISA SCuBA `MS.AAD` tests, and some CIS tests as `CIS.M365.<id>`.
- CIS Microsoft 365 Foundations Benchmark v7.0.0: `CIS_Microsoft_365_Foundations_Benchmark_v7.0.0.xlsx`.
- Starting list: `pim script ideas.docx`.

Status values: **Covered** (the report checks it), **Partial** (the gap is named), an item ID (a remaining item closes the gap), and **Out of scope** (with the reason; run Maester or ZTA for these).

The frameworks scope "privileged" differently from the report. Maester's "Control Plane" (the EntraOps classification) and Microsoft's `isPrivileged` role flag (used by CIS 5.3.1 and ZTA) are not the report's `$Tier0RoleArray`. `ENTRA-USER-DIRECT-ACTIVE` covers Tier 0 to Tier 2, which is broader than Control Plane, but it misses any `isPrivileged` role that the report puts in Tier 3 (R33).

### PIM configuration and standing access

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| Privileged roles are held through PIM: eligible and activated just in time, not permanently active | 21815, 21816, 21876 | MT.1031; CISA MS.AAD.7.4, 7.5 | 5.3.1 | `ENTRA-USER-DIRECT-ACTIVE`, `ENTRA-GROUP-ACTIVE-NO-PIMGROUPS`, `PIMGROUP-PERMANENT-MEMBERS`, `TIER0-PIM-PERMANENT-ACTIVE`, `TIER0-PIM-PERMANENT-ELIGIBLE`, `ROLE-TIER-UNCLASSIFIED`, `SP-ENTRA-ROLE` | Covered. Break-glass Global Administrators are exempt, as CIS 5.3.1 allows. |
| Approval to activate Global Administrator (CIS adds Privileged Role Administrator) | 21817 | CISA MS.AAD.7.6 | 5.3.4, 5.3.5 | `Requires Approval` and `Approvers` columns, `TIER0-PIM-APPROVAL` | Covered |
| Alerts on assignment and activation | 21818, 21819, 21820, 21899 | CISA MS.AAD.7.7, 7.8, 7.9 | – | `PIM notifications` column, `TIER0-PIM-NOTIFICATIONS` | Covered. Log-based alerting (part of 21818) is out of scope. |
| Access reviews for privileged roles | 21855 | – | 5.3.3 | None | R29 (decision pending) |
| Eligible assignments are actually used | – | MT.1030 | 5.3.1 (note) | None | Not planned: needs activation history, and audit logs are kept for only 30 days |

### Global Administrators

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| Number of Global Administrators | 21812 (8 or fewer) | MT.1032; CISA MS.AAD.7.1 (2 to 8) | 1.1.3 (2 to 4) | Summary rows (active, eligible, distinct users), `ENTRA-GA-COUNT` | Covered |
| Few Global Administrators compared with other privileged users | 21813 | CISA MS.AAD.7.2 | – | Summary row `Global Administrator share of Tier 0-1 users` | Covered (Summary only) |

### Admin accounts

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| Privileged accounts are cloud-only | 21814 | MT.1026, MT.1081; CISA MS.AAD.7.3 | 1.1.1 | `ADMIN-SYNCED` (any Entra role) | Covered |
| No productivity licence or mailbox on admin accounts | – | MT.1028 | 1.1.4 | `ADMIN-LICENSED` (enabled mailbox or productivity service plans only; Info when all privileged access is eligible) | Covered |
| No stale accounts in privileged roles | 21854 | MT.1029 | – | `ADMIN-INACTIVE` (90 days), `ADMIN-DISABLED` | Covered |
| Guests do not hold privileged roles | 22128 | MT.1025 | – | `ADMIN-GUEST` (any Entra role or privileged Azure role) | Covered |
| All members are MFA capable | – | – | 5.2.3.4 | No MFA sheet (all member users), `ADMIN-NO-MFA` | Covered |
| Privileged accounts have phishing-resistant methods registered | 21782 | – | 5.2.2.5 (registration only) | `Methods registered` and `Phishing-resistant MFA` columns, `ADMIN-NO-PHISHING-RESISTANT` | Covered |
| Privileged users sign in with phishing-resistant methods | 21781 | – | – | None | Out of scope: needs sign-in log analysis |
| Admin accounts are linked to a primary identity | – | MT.1111, MT.1112 | – | None | Out of scope: needs Defender XDR identity linking |

### Emergency access

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| Two emergency access accounts: cloud-only, unlicensed, Global Administrator, enabled, on the `.onmicrosoft.com` domain | 21835 | – | 1.1.2 | `ADMIN-BREAKGLASS-MISSING`, `ADMIN-BREAKGLASS-CONFIG`, `ADMIN-BREAKGLASS-COUNT` | Covered |
| Emergency access accounts are excluded from CA and not blocked | – | MT.1005, MT.1034, MT.1191 | 1.1.2 | `ADMIN-BREAKGLASS-NOT-EXCLUDED` (every enabled policy that applies to the account) | Covered |
| Emergency access sign-ins are monitored | – | – | 2.2.1 | None | Out of scope: Defender for Cloud Apps or Azure Monitor alert |

### Azure

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| No standing access to every subscription (root scope) | 21788 | MT.1056 | – | `AZ-ROOT-ELEVATED`, `AZ-TIER0-STANDING`, Summary row `Root scope (/)` | Covered |
| Management group creation is restricted | – | MT.1064 | – | None | Out of scope: tenant hierarchy setting |

### Groups

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| No nested groups in PIM for Groups or other role-granting groups | 21882 | – | – | `Nested groups` column on both group sheets, `GROUP-NESTED` | Covered |
| Groups used by CA are in a restricted management administrative unit | 21832 | MT.1035 | – | None | Out of scope: CA |

### Workload identities

| Area | ZTA | Maester | CIS v7 | Report today | Status |
|---|---|---|---|---|---|
| Service principals and agent identities do not hold privileged roles | 21836 | MT.1027, MT.1207, MT.1209, MT.1210 | 5.3.1 (service principal assignments must be time-bound) | `Workload Identities` sheet, `SP-ENTRA-ROLE`, `SP-AZURE-TIER0` | Covered |
| High-risk Graph application permissions (direct or indirect path to Global Administrator) | – | MT.1050, MT.1051, MT.1223 | – | `SP-GRAPH-TIER0`, `SP-GRAPH-HIGH-RISK` | Covered |
| Client secrets and long-lived credentials | 21772, 21773, 21896, 21992 | MT.1027, MT.1198, MT.1199 | 5.1.5.3, 5.1.5.4, 5.1.5.6 (tenant app policy) | `SP-PRIVILEGED-SECRET`, `SP-CREDENTIAL-LONG-LIVED`, `SP-CREDENTIAL-EXPIRED` | Covered for privileged service principals. The tenant app management policy (CIS 5.1.5.6) is not read. |
| Credentials on Microsoft first-party service principals | 21774 | – | – | `SP-FIRSTPARTY-CREDENTIAL` | Covered |
| Owners of privileged apps | 21867, 21868 | MT.1063, MT.1077, MT.1078 | – | `SP-PRIVILEGED-OWNER` | Covered for privileged apps (Maester's view). ZTA 21867 wants every app to have an owner; not checked. |
| Unused privileged apps and permissions | 21770, 21771 | MT.1079 | – | None | Not built: the optional second pass (`SP-PRIVILEGED-INACTIVE`) was left out |

### Conditional Access for admins (out of scope: user decision, 2026-09-30)

The report still does not assess CA coverage. The populate CIS work (C1 to C3 below) seeds CA and authentication settings, but the report does not check them.

The Conditional Access sheet documents every policy for manual review. The report does not assess CA coverage.

| Area | ZTA | Maester | CIS v7 |
|---|---|---|---|
| MFA or phishing-resistant authentication strength for admin roles | 21783 | MT.1006, MT.1024.adminMFAV2; CISA MS.AAD.3.6 | 5.2.2.1, 5.2.2.5 |
| Short sign-in sessions for admins | 21825 | – | 5.2.2.4 |
| Privileged access workstations or compliant devices for admins | 21830 | MT.1014 | – |
| MFA for Azure management | – | MT.1008 | – |

### Other tests reviewed and left out of scope

These are tenant settings that Maester or ZTA already check: ZTA 21787 (tenant creation), 21842 and EIDSCA.AP01 (SSPR for admins), 21859 (GDAP), 21881 and 21912 (Azure resources used by Entra), 21891 and CIS 5.2.4.5 (admin password reset notifications); MT.1090 and CIS 5.1.4.3 (Global Administrator as local administrator on Entra join); MT.1103 (Intune RBAC groups); CIS 2.4.1 and 2.4.2 (priority accounts).

### Report checks with no direct framework test

`TIER0-PIM-MFA`, `TIER0-PIM-JUSTIFICATION`, `TIER0-PIM-TICKETING`, `ADMIN-CA-EXCLUDED`, `GROUP-PRIVILEGED-OWNER`, `GROUP-ROLEASSIGNABLE-UNUSED`, the `AZ-GROUP-*` checks, `AZ-USER-DIRECT-PERMANENT` and the `AZ-PIM-POLICY-*` checks.

## Decisions that shape the code


- Cleanup never changes role policies: resetting the `Intune Administrator` policy to defaults would weaken a real role.

## Remaining work

| ID | Item | Status |
|---|---|---|
| C1 | Populate: CIS conditional access policies, 5.2.2.x, created enabled and targeting the test scope group by default (`$CisCaTargetAllUsers` switches to all users). Tenant has Entra ID P2 | Implemented in populate v4.7; not yet run live. Admin-role controls (5.2.2.1, 5.2.2.4, 5.2.2.5) use the test scope group, a deviation to confirm |
| C2 | Populate: exclude the mod administrator (passed as `-ExcludeUpn`) from the C1 CA policies (CIS 5.3.x). The CIS 5.3.4/5.3.5 approval settings were declined and are not applied | Implemented in populate v4.7 (CA exclusion only); not yet run live |
| C3 | Populate: CIS 5.2.3.x authentication settings, tenant-wide (banned passwords and lockout need `Directory.ReadWrite.All`) | Implemented in populate v4.7; not yet run live. Affects real users. New scopes need a new consent prompt |
| H1 | Report: hide Excel columns that have no data in any row (the CA sheet may already do this; apply to all sheets) | Planned |
| H2 | Report: `ADMIN-LICENSED` checks whether the Exchange service plan is enabled for the user (as Maester does) | Planned: confirm the Maester method first |
| R29 | Access reviews for privileged roles (CIS 5.3.3; ZTA 21855) | Decision pending: needs the new scope `AccessReview.Read.All` (a new consent prompt) and Entra ID P2 or ID Governance |
| R28 seed | Explicit notification recipient on `-Tier0TestRole` | Decision pending: changes the real `Intune Administrator` policy again |
| R13 seed | Test workload identity | Decision pending: creates an app registration and a service principal |
| P8 seed | Authentication context on `-Tier0TestRole` | Decision pending: changes the real `Intune Administrator` policy |
| – | `SP-PRIVILEGED-INACTIVE` from service principal sign-in activity (ZTA 21770, 21771; MT.1079) | Proposed: the optional second pass of R13, not built |
| R25 | Version history moved to `CHANGELOG.md` | Planned (Phase 9) |

Phases 5 to 8 were implemented together and verified in one live run. The Completed work table summarises them; the full specs and the 2026-09-30 review of them are in `PLAN.md` at commit afdfcd7, and the code is in commits eb739df, a502196, 418ec3a, c9fac6c and bfcbd53. Items marked **Decision pending** need the user's go-ahead.

### Working rules (apply to every phase)

- **Run scripts only in a fresh process:** `pwsh -NoProfile -File '.\<script>.ps1' ...` with interactive sign-in. The VS Code PowerShell Extension terminal has another module's `msalruntime.dll` loaded, and both scripts refuse to start there. The WAM sign-in window can hide the real error (the invalid scope `AADSTS70011` showed up as "User canceled"). If sign-in fails with no clear reason, check that every requested scope exists.
- **Live test order:** `Initialize-AuditTestTenant.ps1 -SubscriptionId '<test-subscription-id>'` → the report command populate prints (`Invoke-PrivilegedAccessAudit.ps1 -NamingPrefix 'PIM Report Test' -BreakGlassUpn 'pimreporttestbreakglass@<domain>' -ServiceAccountPrefix 'svc'`) → `Test-AuditReport.ps1`. Populate must end with no failed steps (exit 0). The validator reads the newest `PrivilegedAccessAudit_*.xlsx` and `audit-test.expected.json`.
- **Versioning:** bump `$ScriptVersion` and add one header line (`# vX.Y - <what changed>`) per script changed. The version is part of the default workbook name. Do not copy scripts into `backups/` or restore from it; Git history is the backup.
- **Analyzer:** run the PSScriptAnalyzer bundled with the VS Code PowerShell extension with `-Settings .\PSScriptAnalyzerSettings.psd1`; every script must have 0 findings. Do not add empty `catch` blocks.
- **Populate status lines:** print every tenant change through `Write-Status "<label>: <status>"` so it counts in the step summary; a status starting with `failed` fails the run.
- **Style:** match the existing code. Scripts are OTBS-formatted (4-space indent, one statement per line, multi-line blocks); keep new code in that style. Keep `Set-StrictMode -Version Latest` safety: use `Get-PropertyValue` / `Get-Path` for Graph/ARM objects, wrap collections in `@()` before `.Count`, and do not add `$findings`-style script-scope names that clash with `$script:findingRows` or `$script:findingKeys`.
- **Findings:** always emit through `Add-Finding -CheckId -Severity -Area -Object -Detail -Remediation`. Add every new CheckId to the "Finding check IDs (R18)" table, and add its framework IDs to the framework mapping and to `$FindingReferences` in `Invoke-PrivilegedAccessAudit.ps1`.
- **Graph scopes:** any new endpoint must have its delegated scope added to `$RequiredGraphScopes` in the relevant script. Check the scope name exists in the [Graph permissions reference](https://learn.microsoft.com/graph/permissions-reference) first: a single invalid name breaks sign-in for the whole script. The report's app sign-in checks the same names as application permissions, so the name must exist as an application permission too, and the README list must be updated. Add a `$BroaderGraphScopes` entry only when the broader permission covers every call that uses the scope.
- **Tests per phase:** (1) parse all three scripts with `[System.Management.Automation.Language.Parser]::ParseFile`; (2) mock-test new helpers under StrictMode with Graph SDK, REST hashtable and ARM shapes; (3) add `New-Check` entries in populate for every new column/finding; (4) run live and get 100% non-optional PASS.
- **Safety:** changes to real (non-test) objects and deletions need explicit user confirmation. Populate must only touch objects named with the configured `$Prefix`, the test users, configured `$DynamicGroupName` and `$ResourceGroupName`. The existing exceptions are the `$Tier0TestRole` policy and the Reader assignments at the root management group and the subscription; do not add more without asking.
- **Commits:** commit at the end of every phase. Ask the user before pushing.

### Specs for the pending decisions

- **R28 seed** (changes the real `Intune Administrator` policy again): make the signed-in account the explicit recipient on `Notification_Admin_EndUser_Assignment` of `-Tier0TestRole` only. `TIER0-PIM-NOTIFICATIONS` for that role then names exactly the other two rules; change the `finding-tier0-notifications` check to match.
- **R29 Access reviews for privileged roles** (CIS 5.3.3; ZTA 21855):
  - New scope `AccessReview.Read.All`. Confirm it in the permissions reference first; adding it triggers a new consent prompt. Access reviews need Entra ID P2 or ID Governance. On 403 or a licence error, the column reads `Unknown` and no findings are raised.
  - Read `GET /v1.0/identityGovernance/accessReviews/definitions` and match definitions whose `scope.resourceScopes[].query` contains `/roleDefinitions/<role id>`. New `Access review` column on PIM Role Configurations: name, recurrence and status, or `None`.
  - `ROLE-NO-ACCESS-REVIEW` (Medium) for roles that have members but no active review recurring monthly or more often. Roles checked: the six in CIS 5.3.3 (Global Administrator, Privileged Role Administrator, Exchange Administrator, SharePoint Administrator, Teams Administrator and Security Administrator) and the other Tier 0 roles.
  - No seed: reviews need a Governance licence and send email. Test: the column exists.
- **R13 seed** (creates an app registration and a service principal): `"$Prefix Workload Identity"` with no credentials, Reader on the test resource group and Directory Readers (Tier 3, so it shows on the sheet without a finding). Add a `workload-identity-row` check, and add the service principal and its app registration to `-Cleanup` (delete the app registration; its service principal goes with it).
- **`SP-PRIVILEGED-INACTIVE`** (Medium; ZTA 21770, 21771; MT.1079): a privileged service principal with no sign-in for 90 days, from `beta/reports/servicePrincipalSignInActivities` (`AuditLog.Read.All`, already held). Add a `Last sign-in` column to the Workload Identities sheet.
- **Authentication-context seed** (changes the real `Intune Administrator` policy): only if a context class reference already exists (never create one), require it on `-Tier0TestRole` activation (`AuthenticationContext_EndUser_Assignment`). Add an optional check on the `Authentication Context` column.

### Phase 9: Repository hygiene (R25) (Planned)

- Move the version-history comment blocks into `CHANGELOG.md`, leaving one line per script (`# See CHANGELOG.md`). Use a separate commit with no behaviour change.
- Leave `backups/` as it is: do not delete it, add to it or use it (user decision, 2026-09-30).

### Status tracking

After each phase, update the versions line, the Completed work table (one row per phase), the "Finding check IDs (R18)" table, the Status column of the framework mapping and the Remaining work table. Then commit.

