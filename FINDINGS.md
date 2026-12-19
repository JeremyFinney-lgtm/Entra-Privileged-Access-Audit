# Findings reference

`Invoke-PrivilegedAccessAudit.ps1` writes one row per finding to the **Findings** sheet of the workbook. This page lists every check ID, when it is raised, and its severity. For how each check maps to CIS, Zero Trust Assessment, Maester and CISA SCuBA, see [FRAMEWORK-MAPPING.md](FRAMEWORK-MAPPING.md).

## Findings sheet columns

| Column | Content |
|---|---|
| CheckId | Stable ID from the tables below. Filter on it to track a check across runs. |
| Severity | `Critical`, `High`, `Medium`, `Low` or `Info`. |
| Area | The part of the tenant the finding is about (for example `Admin accounts` or `Azure RBAC`). |
| Object | The user, group, role, policy or service principal the finding is about. |
| Detail | What was found. |
| Remediation | What to change. |
| References | Framework test IDs for the check, from `$FindingReferences` in the script. Empty when no framework has a direct test. |

The same check, object and detail are reported once per run.

## Terms used below

- **Tier 0 to Tier 3 (Entra roles):** the report's own role classification, set by `$Tier0RoleArray`, `$Tier1RoleArray` and `$Tier2RoleArray` in the script. Every other role is Tier 3. Tier 0 is Global Administrator, Privileged Role Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator, Conditional Access Administrator, Hybrid Identity Administrator, Security Administrator, Intune Administrator, Domain Name Administrator and Partner Tier2 Support.
- **Azure Tier 0:** Owner, User Access Administrator or Role Based Access Control Administrator at the root scope (`/`), a management group or a subscription.
- **Privileged Azure role:** a role in `$AzurePrivilegedRoleArray` (Owner, Contributor, User Access Administrator, Role Based Access Control Administrator, Key Vault Administrator, Security Admin and others).
- **Permanent / active / eligible:** an *active* assignment grants access now; an *eligible* one must be activated through PIM. *Permanent* means no end date.
- **Break-glass accounts:** the accounts passed in `-BreakGlassUpn`. They are exempt from the checks that would otherwise flag a correctly configured emergency-access account.
- **Service accounts:** users whose UPN starts with `-ServiceAccountPrefix`. They are exempt from the direct-assignment, licence and phishing-resistant checks.
- **Guest privilege:** guest and external users are flagged by `ADMIN-GUEST`, but are not checked for a tenant-assigned Entra ID P2 plan because their licence is supplied by the home tenant.

### Severity of Entra role assignments

`ENTRA-USER-DIRECT-ACTIVE` and `ENTRA-GROUP-ACTIVE-NO-PIMGROUPS` take their severity from the assignment:

| Assignment | Severity |
|---|---|
| Permanent, Tier 0 role | Critical |
| Permanent, Tier 1 or Tier 2 role | High |
| Time-bound | Medium |

## Entra roles and Tier 0 role policy

| CheckId | Severity | Raised when |
|---|---|---|
| ENTRA-USER-DIRECT-ACTIVE | Critical / High / Medium | A user is directly active in a Tier 0–2 Entra role. Tier 3 roles, service accounts and break-glass Global Administrators are excluded. |
| ENTRA-GROUP-ACTIVE-NO-PIMGROUPS | Critical / High / Medium | A group has an active Entra role and PIM for Groups is not enabled on it. |
| ENTRA-GA-COUNT | Medium | Fewer than 2 or more than 4 distinct users hold Global Administrator, by any path (direct, group or eligible). |
| ROLE-TIER-UNCLASSIFIED | Info | Microsoft marks a role as privileged (`isPrivileged`), but the report puts it in Tier 3. Review the tier lists in the script. |
| TIER0-PIM-MFA | High | A Tier 0 role does not require MFA on activation. |
| TIER0-PIM-JUSTIFICATION | High | A Tier 0 role does not require a justification on activation. |
| TIER0-PIM-TICKETING | Medium | A Tier 0 role does not require ticket information on activation. |
| TIER0-PIM-PERMANENT-ELIGIBLE | High | A Tier 0 role policy allows permanent eligible assignments. |
| TIER0-PIM-PERMANENT-ACTIVE | Critical | A Tier 0 role policy allows permanent active assignments. |
| TIER0-PIM-APPROVAL | Medium | Global Administrator or Privileged Role Administrator activation needs no approval, or has no approver. |
| TIER0-PIM-NOTIFICATIONS | Medium | A Tier 0 role's admin notification rules are off or have no explicit recipient. |

## Groups

| CheckId | Area | Severity | Raised when |
|---|---|---|---|
| PIMGROUP-PERMANENT-MEMBERS | PIM for Groups | High | A PIM-enabled group that grants an Entra or Azure role has permanent members, who bypass activation. |
| GROUP-PRIVILEGED-OWNER | Group owners | High / Medium | A role-granting group has owners or PIM-eligible owners. High if any owner is not Tier 0. |
| GROUP-NESTED | Nested groups | High (Tier 0) / Medium | A role-granting group contains other groups. |
| GROUP-CA-NOT-PROTECTED | Conditional Access groups | High | An enabled or report-only Conditional Access group is neither role-assignable nor management-restricted. Unreadable group properties produce an incomplete report, not a finding. |
| GROUP-TIER0-NOT-PROTECTED | Tier 0 groups | High | A group granting Entra or Azure Tier 0 access, or a group eligible for PIM membership in such a group, is neither role-assignable nor management-restricted. Unreadable group properties produce an incomplete report, not a finding. |
| GROUP-ROLEASSIGNABLE-UNUSED | Entra groups | Low | A role-assignable group holds no Entra or Azure role, and no Conditional Access policy references it. |

## Azure RBAC and PIM for Azure resources

| CheckId | Area | Severity | Raised when |
|---|---|---|---|
| AZ-ROOT-ELEVATED | Azure RBAC | Critical | User Access Administrator is assigned at the root scope (`/`). |
| AZ-TIER0-STANDING | Azure RBAC | Critical | A user (directly), or a group without PIM for Groups, holds permanent or admin-assigned active Azure Tier 0 access. |
| AZ-USER-DIRECT-PERMANENT | Azure RBAC | High (privileged role) / Low | A user holds a permanent direct Azure role assignment. |
| AZ-GROUP-PERMANENT-ROLE | Azure RBAC | High (privileged role) / Low / Info | A group holds a permanent (non-PIM) Azure role. Info when PIM for Groups is enabled and the group has no permanent members, so access is still gated by activation. |
| AZ-GROUP-PRIVILEGED-ROLE | Azure RBAC | Medium | A privileged Azure role is granted through a group. |
| AZ-GROUP-STANDING-MEMBERS | Azure RBAC | High (privileged role) / Medium | PIM for Groups is not enabled and the group holds permanent or active Azure access, so its members have standing access. |
| AZ-GROUP-NOT-ROLEASSIGNABLE | Azure RBAC | Medium | A group grants a privileged Azure role but is not role-assignable, so Groups Administrators, User Administrators and group owners can change its membership. |
| AZ-GROUP-ENTRA-AND-AZURE | Azure RBAC | Medium | A role-assignable group grants both Entra roles and Azure roles. |
| AZ-PIM-POLICY-MFA | Azure role policy | High | The PIM for Azure resources policy of an Azure Tier 0 role, at a management group or subscription, does not require MFA on activation. |
| AZ-PIM-POLICY-APPROVAL | Azure role policy | Medium | The PIM for Azure resources policy of an Azure Tier 0 role does not require approval to activate. |
| AZ-PIM-POLICY-PERMANENT-ACTIVE | Azure role policy | High | The PIM for Azure resources policy of Owner, User Access Administrator, Role Based Access Control Administrator or Contributor permits permanent active assignments. |

## Admin accounts

These checks apply to every user with privileged access: any Entra role, or a privileged Azure role.

| CheckId | Severity | Raised when |
|---|---|---|
| ADMIN-NO-MFA | High | The account is not MFA capable. Break-glass accounts are exempt. |
| ADMIN-NO-PHISHING-RESISTANT | High (Entra or Azure Tier 0) / Medium | The account has no passkey, FIDO2 security key or Windows Hello for Business registered. Not raised together with `ADMIN-NO-MFA`, or for guests, service accounts and disabled accounts. |
| ADMIN-CA-EXCLUDED | High | The account is excluded from at least one enabled Conditional Access policy. Break-glass accounts are exempt. |
| ADMIN-GUEST | High (Tier 0) / Medium | A guest or external (`#EXT#`) account holds privileged access. |
| ADMIN-SYNCED | High (Tier 0) / Medium | An on-premises synced account holds an Entra role. |
| ADMIN-NO-ENTRA-P2 | Medium | The account has privileged access but no enabled Microsoft Entra ID P2 service plan. Guest, service and break-glass accounts are exempt. |
| ADMIN-LICENSED | Low / Info | The account has an enabled Exchange service plan that provides a mailbox. Info when all of its privileged access is PIM-eligible. Service accounts are exempt; break-glass accounts are checked. |
| ADMIN-DISABLED | Medium | A disabled account still holds privileged access. |
| ADMIN-INACTIVE | Medium | An enabled account has not signed in successfully in 90 days (`$InactiveDaysThreshold`). Break-glass accounts are exempt. |

## Break-glass accounts

Raised only when `-BreakGlassUpn` is supplied.

| CheckId | Severity | Raised when |
|---|---|---|
| ADMIN-BREAKGLASS-MISSING | Medium | A `-BreakGlassUpn` account was not found, or is disabled. |
| ADMIN-BREAKGLASS-COUNT | Medium | Fewer than two of the `-BreakGlassUpn` accounts exist and are enabled. |
| ADMIN-BREAKGLASS-CONFIG | Medium | A break-glass account is synced, licensed, not an active Global Administrator, or not on an `*.onmicrosoft.com` domain. |
| ADMIN-BREAKGLASS-NOT-EXCLUDED | Medium | An enabled Conditional Access policy applies to a break-glass account without excluding it. |

## Workload identities

A service principal is *privileged* when it raises `SP-ENTRA-ROLE`, `SP-AZURE-TIER0`, `SP-GRAPH-TIER0` or `SP-GRAPH-HIGH-RISK`.

| CheckId | Severity | Raised when |
|---|---|---|
| SP-ENTRA-ROLE | Critical / High / Medium | A service principal holds a Tier 0–2 Entra role, directly or through a role-assignable group. Critical for a permanent active Tier 0 role; High for any other Tier 0 role or a permanent active Tier 1–2 role. |
| SP-AZURE-TIER0 | High | A service principal holds Azure Tier 0 access. |
| SP-GRAPH-TIER0 | Critical | A service principal has a Graph application permission with a direct path to Global Administrator (`$GraphTier0Permissions`). |
| SP-GRAPH-HIGH-RISK | High (indirect path) / Medium (all mail or files) | A service principal has a Graph application permission with an indirect path to Global Administrator (`$GraphIndirectPermissions`), or access to all mail or files (`$GraphDataAccessPermissions`). |
| SP-PRIVILEGED-SECRET | High | A privileged service principal has an unexpired client secret on the app registration or the service principal. |
| SP-CREDENTIAL-LONG-LIVED | Medium | A privileged service principal has an unexpired credential valid for more than 180 days (`$CredentialMaxDays`). |
| SP-CREDENTIAL-EXPIRED | Info | Expired credentials remain on a service principal listed on the Workload Identities sheet. |
| SP-PRIVILEGED-INACTIVE | Medium | A privileged service principal has no recorded sign-in for more than 90 days, or is more than 90 days old and has never signed in. Unreadable sign-in data is reported as unknown and does not raise a finding. |
| SP-PRIVILEGED-OWNER | High (guest or not Tier 0) / Medium | A privileged app registration or service principal has owners. |
| SP-FIRSTPARTY-CREDENTIAL | High | A Microsoft first-party service principal has unexpired credentials. Checked across every service principal. |

Microsoft first-party service principals raise only `SP-FIRSTPARTY-CREDENTIAL`. Managed identities raise no credential findings, because Azure issues and rotates their credentials. A SAML token-signing certificate is not counted as a credential. Sign-in inactivity is evaluated after service-principal privilege has been established.

## Adding a check

1. Emit it with `Add-Finding -CheckId -Severity -Area -Object -Detail -Remediation`.
2. Add its framework IDs to `$FindingReferences` in `Invoke-PrivilegedAccessAudit.ps1`.
3. Add a row to this page and to [FRAMEWORK-MAPPING.md](FRAMEWORK-MAPPING.md).
4. Add a `New-Check` entry in `development/Initialize-AuditTestTenant.ps1` if the test tenant can seed it.
