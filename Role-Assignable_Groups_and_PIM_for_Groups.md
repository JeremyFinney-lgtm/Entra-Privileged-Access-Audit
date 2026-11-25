# Role-Assignable Groups and PIM for Groups

Comparison, relationship and implementation patterns

> **Key distinction:** Role assignability determines whether a group can hold a Microsoft Entra directory role. PIM for Groups determines whether membership or ownership can be activated just in time. These are independent properties.

## 1. Role-assignable vs non-role-assignable groups

| Area | Role-assignable group | Non-role-assignable group |
| --- | --- | --- |
| Primary purpose | Can receive a Microsoft Entra directory role, such as Global Reader or Exchange Administrator. | Used for application access, Azure RBAC, licensing, collaboration, Intune, Conditional Access targeting and similar scenarios. |
| Entra role assignment | Supported. | Not supported. |
| Creation setting | Created with `isAssignableToRole = true`. | Created with `isAssignableToRole = false`, the default. |
| Can the setting change later? | No. Role assignability is fixed when the group is created. | No. An existing non-role-assignable group cannot be converted. |
| Dynamic membership | Not supported. | Generally supported, but dynamic groups cannot be managed through PIM for Groups. |
| Who can manage it | More tightly restricted. Typically Global Administrator, Privileged Role Administrator or an authorised group owner. | A broader set of roles can manage it, depending on context, including Groups Administrator and Identity Governance Administrator. |
| Protection of active members | Additional protections reduce the risk of lower-privileged administrators using credential changes to inherit privilege. | Does not receive the same enhanced protections. |
| Tenant limit | Maximum 500 role-assignable groups per tenant. | Not subject to the 500 role-assignable-group limit. |
| Typical example | A group assigned the Exchange Administrator role. | A group granting access to an enterprise application or Azure resource. |

## 2. Relationship with PIM for Groups

Think of the configuration as two separate dimensions:

- **Role-assignable:** Can a Microsoft Entra directory role be assigned to this group?
- **PIM-managed:** Can group membership or ownership be eligible, temporarily activated and governed through controls such as MFA, approval, justification and a maximum activation duration?

| Configuration | Valid? | Typical use |
| --- | --- | --- |
| Role-assignable + PIM-managed | Yes | Users activate temporary membership in a group that is actively assigned an Entra role. (pattern 2) |
| Role-assignable + not PIM-managed | Yes | Permanent membership in a group assigned an Entra role (as active or eligible). (pattern 1) |
| Non-role-assignable + PIM-managed | Yes | Temporary access to an application, Azure resource or sensitive security group. (used for Tier 1 and 2 Azure and app resources) |
| Non-role-assignable + not PIM-managed | Yes | Standard group with conventional permanent membership. |

PIM for Groups can govern eligible membership and eligible ownership for both supported security groups and Microsoft 365 groups. Each managed group has separate activation policies for members and owners.

- Dynamic membership groups cannot be managed through PIM for Groups.
- Groups synchronised from an on-premises environment cannot be managed through PIM for Groups.
- Once a supported group is brought under PIM management, it cannot be removed from PIM management.

## 3. Two just-in-time patterns for Microsoft Entra roles

### Pattern 1: Active group membership, eligible role assignment

**User -> active member -> Role-assignable group -> eligible assignment -> Entra role**

Users remain members of the group, while the group activates the Microsoft Entra role when needed through PIM for Microsoft Entra roles.

### Pattern 2: Eligible group membership, active role assignment

**User -> eligible membership -> Role-assignable group -> active assignment -> Entra role**

The group permanently holds the Microsoft Entra role, while users activate their group membership when privileged access is required.

> **Implementation note:** For roles with permissions in SharePoint, Exchange or Microsoft Purview, Microsoft recommends Pattern 1 because group-membership activation can introduce downstream permission-propagation delays.[^1]

| Role activation managed by PIM (Role assignable group enabled) | Membership managed by PIM (PIM for Groups enabled) | Usage Scenario | Target State Usage |
| --- | --- | --- | --- |
| y | y | Users activate temporary membership in a group that is actively assigned an Entra role. (pattern 2) | Assigning Tier 0 Azure or app permissions. |
| y | n | Permanent membership in a group assigned an eligible Entra role active or). (pattern 1) | Assigning Entra admin roles. |
| n | y | Temporary access to an application, Azure resource or sensitive security group. | Assigning Tier 1 and 2 Azure or app permissions. |
| n | n | Standard group with conventional permanent membership. | Assigning non-privileged Azure or app permissions. |

## 4. Administrative permission differences

- Role-assignable groups use `groupsAssignableToRoles` permissions. Management normally requires Privileged Role Administrator, Global Administrator or active group ownership.
- Non-role-assignable groups use regular `groups` permissions. Management can normally be performed by roles such as Groups Administrator, Identity Governance Administrator or an active group owner.

## References

- [Microsoft Learn: Privileged Identity Management (PIM) for Groups](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups)
- [Microsoft Learn: Bring groups into Privileged Identity Management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/groups-discover-groups)
- [Microsoft Learn: Create a role-assignable group in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/groups-create-eligible)

[^1]: https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/concept-pim-for-groups#make-a-group-of-users-eligible-for-a-microsoft-entra-role
