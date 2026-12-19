# Framework mapping

How the checks in `Invoke-PrivilegedAccessAudit.ps1` map to the Microsoft Zero Trust Assessment (ZTA), Maester (including its CISA SCuBA tests) and the CIS Microsoft 365 Foundations Benchmark v7.0.0. Check IDs are described in [FINDINGS.md](FINDINGS.md).

## Sources

All test IDs on this page were checked against these sources on 2026-11-26:

- **ZTA:** `src/powershell/tests/TestMeta.json` in [microsoft/zerotrustassessment](https://github.com/microsoft/zerotrustassessment). The repository is archived; the test IDs have not changed.
- **Maester:** [maester365/maester](https://github.com/maester365/maester) v3.0.0 and the [Maester test docs](https://maester.dev/docs/tests/). This includes the CISA SCuBA `MS.AAD` tests.
- **CIS:** [CIS Microsoft 365 Foundations Benchmark](https://www.cisecurity.org/benchmark/microsoft_365) v7.0.0. Controls are referred to by ID only; the benchmark text is not reproduced here.

## Status values

- **Covered:** the report checks it.
- **Partial:** the report checks part of it; the gap is named.
- **Planned:** an item in [development/PLAN.md](development/PLAN.md) closes the gap.
- **Out of scope:** the reason is given. Run Maester or ZTA for these.

The frameworks scope "privileged" differently from the report. Maester's "Control Plane" (the EntraOps classification) and Microsoft's `isPrivileged` role flag (used by CIS 5.3.1 and ZTA) are not the report's Tier 0. `ENTRA-USER-DIRECT-ACTIVE` covers Tier 0 to Tier 2, which is broader than Control Plane. Any `isPrivileged` role that the report puts in Tier 3 raises `ROLE-TIER-UNCLASSIFIED`.

## By area

### PIM configuration and standing access

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| Privileged roles are held through PIM: eligible and activated just in time, not permanently active | 21815, 21816, 21876 | MT.1031; CISA MS.AAD.7.4, 7.5 | 5.3.1 | `ENTRA-USER-DIRECT-ACTIVE`, `ENTRA-GROUP-ACTIVE-NO-PIMGROUPS`, `PIMGROUP-PERMANENT-MEMBERS`, `TIER0-PIM-PERMANENT-ACTIVE`, `TIER0-PIM-PERMANENT-ELIGIBLE`, `ROLE-TIER-UNCLASSIFIED`, `SP-ENTRA-ROLE` | Covered. Break-glass Global Administrators are exempt, as CIS 5.3.1 allows. |
| Approval to activate Global Administrator (CIS adds Privileged Role Administrator) | 21817 | CISA MS.AAD.7.6 | 5.3.4, 5.3.5 | `TIER0-PIM-APPROVAL`; `Requires Approval` and `Approvers` columns | Covered |
| Alerts on assignment and activation | 21818, 21819, 21820, 21899 | CISA MS.AAD.7.7, 7.8, 7.9 | – | `TIER0-PIM-NOTIFICATIONS`; `PIM notifications` column | Covered. Log-based alerting (part of 21818) is out of scope. |
| Access reviews for privileged roles | 21855 | – | 5.3.3 | None | Planned (R29) |
| Eligible assignments are actually used | – | MT.1030 | – | None | Out of scope: needs activation history, and audit logs are kept for only 30 days |

### Global Administrators

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| Number of Global Administrators | 21812 (8 or fewer) | MT.1032; CISA MS.AAD.7.1 (2 to 8) | 1.1.3 (2 to 4) | `ENTRA-GA-COUNT`; Summary rows (active, eligible, distinct users) | Covered, using the stricter CIS range |
| Few Global Administrators compared with other privileged users | 21813 | CISA MS.AAD.7.2 | – | Summary row `Global Administrator share of Tier 0-1 users` | Partial: Summary only, no finding |

### Admin accounts

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| Privileged accounts are cloud-only | 21814 | MT.1026, MT.1081; CISA MS.AAD.7.3 | 1.1.1 | `ADMIN-SYNCED` (any Entra role) | Covered |
| Privileged accounts can use risk-based Conditional Access | 21797, 21799 | MT.1012, MT.1013 | 5.2.2.6, 5.2.2.7 | `ADMIN-NO-ENTRA-P2` (no enabled `AAD_PREMIUM_P2` service plan) | Partial: verifies the per-account entitlement, while the risk-policy checks verify configuration |
| No mailbox on admin accounts | – | MT.1028 | 1.1.4 | `ADMIN-LICENSED` (enabled Exchange mailbox service plan; Info when all privileged access is eligible) | Covered for mailboxes; partial for CIS 1.1.4's broader application-footprint requirement |
| No stale accounts in privileged roles | 21854 | MT.1029 | – | `ADMIN-INACTIVE` (90 days), `ADMIN-DISABLED` | Covered |
| Guests do not hold privileged roles | 22128 | MT.1025 | – | `ADMIN-GUEST` (any Entra role or privileged Azure role) | Covered |
| All members are MFA capable | – | – | 5.2.3.4 | `ADMIN-NO-MFA`; No MFA sheet (all member users) | Covered |
| Privileged accounts have phishing-resistant methods registered | 21782 | – | 5.2.2.5 | `ADMIN-NO-PHISHING-RESISTANT`; `Methods registered` and `Phishing-resistant MFA` columns | Covered for ZTA 21782. Partial for CIS 5.2.2.5, which requires a Conditional Access authentication strength; the report checks only that the methods are registered. |
| Privileged users sign in with phishing-resistant methods | 21781 | – | – | None | Out of scope: needs sign-in log analysis |
| Admin accounts are linked to a primary identity | – | MT.1111, MT.1112 | – | None | Out of scope: needs Defender XDR identity linking |

### Emergency access

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| Two emergency access accounts: cloud-only, unlicensed, Global Administrator, enabled, on an `*.onmicrosoft.com` domain | 21835 | – | 1.1.2 | `ADMIN-BREAKGLASS-MISSING`, `ADMIN-BREAKGLASS-CONFIG`, `ADMIN-BREAKGLASS-COUNT` | Covered when `-BreakGlassUpn` is supplied |
| Emergency access accounts are excluded from Conditional Access and not blocked | – | MT.1005, MT.1034, MT.1191 | 1.1.2 | `ADMIN-BREAKGLASS-NOT-EXCLUDED` (every enabled policy that applies to the account) | Covered when `-BreakGlassUpn` is supplied |
| Emergency access sign-ins are monitored | – | – | 2.2.1 | None | Out of scope: a Defender for Cloud Apps or Azure Monitor alert |

### Azure

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| No standing access to all subscriptions (root scope) | 21788 | MT.1056 | – | `AZ-ROOT-ELEVATED`, `AZ-TIER0-STANDING`; Summary row `Root scope (/)` | Covered |
| Management group creation is restricted | – | MT.1064 | – | None | Out of scope: tenant hierarchy setting |

### Groups

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| No nested groups in PIM for Groups or other role-granting groups | 21882 | – | – | `GROUP-NESTED`; `Nested groups` column on both group sheets | Covered |
| Groups used by Conditional Access are protected from unrestricted membership changes | 21832 | MT.1035 | – | `GROUP-CA-NOT-PROTECTED` | Covered: accepts a role-assignable group or an RMAU-protected group |
| Tier 0 groups and eligible membership groups are protected from unrestricted membership changes | – | – | – | `GROUP-TIER0-NOT-PROTECTED` | Covered: checks Entra Tier 0, Azure Tier 0 and nested PIM-eligible group principals |

### Workload identities

| Area | ZTA | Maester | CIS v7 | Report | Status |
|---|---|---|---|---|---|
| Service principals and agent identities do not hold privileged roles | 21836 | MT.1027, MT.1207, MT.1209 | 5.3.1 (service principal assignments must be time-bound) | `SP-ENTRA-ROLE`, `SP-AZURE-TIER0`; Workload Identities sheet | Covered. Agent *users* (MT.1210) are not checked separately. |
| High-risk Graph application permissions (direct or indirect path to Global Administrator) | – | MT.1050, MT.1051, MT.1223 | – | `SP-GRAPH-TIER0`, `SP-GRAPH-HIGH-RISK` | Covered |
| Client secrets and long-lived credentials | 21772, 21773, 21896, 21992 | MT.1027, MT.1198, MT.1199 | 5.1.5.3, 5.1.5.4, 5.1.5.6 | `SP-PRIVILEGED-SECRET`, `SP-CREDENTIAL-LONG-LIVED`, `SP-CREDENTIAL-EXPIRED` | Partial: checked per privileged service principal. The CIS controls are tenant app management policies, which the report does not read. MT.1199 also flags credentials that expire soon; the report flags only expired ones. |
| Credentials on Microsoft first-party service principals | 21774 | – | – | `SP-FIRSTPARTY-CREDENTIAL` | Covered |
| Owners of privileged apps | 21867, 21868 | MT.1063, MT.1077, MT.1078 | – | `SP-PRIVILEGED-OWNER` (High for guest owners) | Partial: covers MT.1077, MT.1078 and ZTA 21868 for privileged apps. ZTA 21867 (every app has an owner) and MT.1063 (app owners have MFA) are not checked. |
| Unused privileged apps and permissions | 21770, 21771 | MT.1079 | – | `SP-PRIVILEGED-INACTIVE`; `Last sign-in` on Workload Identities | Partial: checks 90-day service-principal inactivity, not per-permission usage |

### Conditional Access for admins (out of scope)

The report does not assess Conditional Access coverage. The Conditional Access sheet documents every policy for manual review. Use Maester or ZTA for these:

| Area | ZTA | Maester | CIS v7 |
|---|---|---|---|
| MFA or phishing-resistant authentication strength for admin roles | 21783 | MT.1006, MT.1024 (`adminMFAV2`); CISA MS.AAD.3.6 | 5.2.2.1, 5.2.2.5 |
| Short sign-in sessions for admins | 21825 | – | 5.2.2.4 |
| Privileged access workstations or compliant devices for admins | 21830 | MT.1014 | – |
| MFA for Azure management | – | MT.1008 | – |

### Other tests reviewed and left out of scope

These are tenant settings that Maester or ZTA already check:

- ZTA 21787 (tenant creation), 21842 (SSPR for admins), 21859 (GDAP), 21881 and 21912 (Azure resources used by Entra), 21891 (admin password reset notifications).
- Maester MT.1090 and CIS 5.1.4.3 (Global Administrator as local administrator on Entra join); MT.1103 (Intune RBAC groups).
- CIS 2.4.1 and 2.4.2 (priority accounts), 5.2.4.5 (admin password reset notifications).

### Report checks with no direct framework test

`TIER0-PIM-MFA`, `TIER0-PIM-JUSTIFICATION`, `TIER0-PIM-TICKETING`, `ADMIN-CA-EXCLUDED`, `GROUP-PRIVILEGED-OWNER`, `GROUP-ROLEASSIGNABLE-UNUSED`, the `AZ-GROUP-*` checks, `AZ-USER-DIRECT-PERMANENT` and the `AZ-PIM-POLICY-*` checks.

## By check ID

The **References** column of the Findings sheet. Keep this table in step with `$FindingReferences` in `Invoke-PrivilegedAccessAudit.ps1`.

| CheckId | References |
|---|---|
| ENTRA-GROUP-ACTIVE-NO-PIMGROUPS | CIS 5.3.1; ZTA 21815, 21816; MT.1031; CISA MS.AAD.7.4 |
| ENTRA-USER-DIRECT-ACTIVE | CIS 5.3.1; ZTA 21815, 21816; MT.1031; CISA MS.AAD.7.4, 7.5 |
| PIMGROUP-PERMANENT-MEMBERS | CIS 5.3.1; ZTA 21815 |
| TIER0-PIM-PERMANENT-ACTIVE | CIS 5.3.1; ZTA 21815; CISA MS.AAD.7.4 |
| TIER0-PIM-APPROVAL | CIS 5.3.4, 5.3.5; ZTA 21817; CISA MS.AAD.7.6 |
| TIER0-PIM-NOTIFICATIONS | ZTA 21819, 21820, 21899; CISA MS.AAD.7.7, 7.8, 7.9 |
| ENTRA-GA-COUNT | CIS 1.1.3; ZTA 21812; MT.1032; CISA MS.AAD.7.1 |
| ROLE-TIER-UNCLASSIFIED | CIS 5.3.1; ZTA 21815, 21816 |
| ADMIN-SYNCED | CIS 1.1.1; ZTA 21814; MT.1026, MT.1081; CISA MS.AAD.7.3 |
| ADMIN-LICENSED | CIS 1.1.4; MT.1028 |
| ADMIN-NO-ENTRA-P2 | CIS 5.2.2.6, 5.2.2.7; ZTA 21797, 21799; MT.1012, MT.1013 |
| ADMIN-INACTIVE | ZTA 21854; MT.1029 |
| ADMIN-DISABLED | ZTA 21854; MT.1029 |
| ADMIN-GUEST | ZTA 22128; MT.1025 |
| ADMIN-NO-MFA | CIS 5.2.3.4 |
| ADMIN-NO-PHISHING-RESISTANT | ZTA 21782; CIS 5.2.2.5 |
| ADMIN-BREAKGLASS-MISSING | CIS 1.1.2; ZTA 21835 |
| ADMIN-BREAKGLASS-CONFIG | CIS 1.1.2; ZTA 21835 |
| ADMIN-BREAKGLASS-COUNT | CIS 1.1.2; ZTA 21835 |
| ADMIN-BREAKGLASS-NOT-EXCLUDED | CIS 1.1.2; MT.1005, MT.1034, MT.1191 |
| GROUP-NESTED | ZTA 21882 |
| GROUP-CA-NOT-PROTECTED | ZTA 21832; MT.1035 |
| AZ-ROOT-ELEVATED | ZTA 21788; MT.1056 |
| AZ-TIER0-STANDING | ZTA 21788 |
| SP-ENTRA-ROLE | CIS 5.3.1; ZTA 21836; MT.1027, MT.1207, MT.1209 |
| SP-AZURE-TIER0 | ZTA 21836 |
| SP-PRIVILEGED-INACTIVE | ZTA 21770, 21771; MT.1079 |
| SP-GRAPH-TIER0 | MT.1050, MT.1223 |
| SP-GRAPH-HIGH-RISK | MT.1051, MT.1223 |
| SP-PRIVILEGED-SECRET | CIS 5.1.5.3; ZTA 21772; MT.1027 |
| SP-CREDENTIAL-LONG-LIVED | CIS 5.1.5.4, 5.1.5.6; ZTA 21773, 21992; MT.1198 |
| SP-FIRSTPARTY-CREDENTIAL | ZTA 21774, 21896 |
| SP-PRIVILEGED-OWNER | ZTA 21868; MT.1077, MT.1078 |
| SP-CREDENTIAL-EXPIRED | MT.1199 |
