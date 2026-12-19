# Test-tenant setup and validation

> **Warning:** `Initialize-AuditTestTenant.ps1` changes the connected tenant, including tenant-wide settings when `-ApplyCisBaseline` is used. Run it only in a dedicated test or demo tenant.

The test tooling proves that the audit detects what it should. Three steps make up the cycle:

1. `Initialize-AuditTestTenant.ps1` creates known-bad test fixtures and writes the expected results.
2. `..\Invoke-PrivilegedAccessAudit.ps1` runs against the test tenant.
3. `Test-AuditReport.ps1` checks the workbook against the expected results.

Run all commands below from the repository root.

## Populate a test tenant

```powershell
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 `
  -SubscriptionId '<test-subscription-id>'
```

`-SubscriptionId` is optional. Supply it to run the Azure test cases. Without it, the script skips Azure-only fixtures, module loading, sign-in, resource-group setup and Azure validation checks.

Setup is limited to tenants with no more than 100 enabled users. Recheck that the tenant is dedicated, then pass `-AllowLargeTenant` only when the limit must be exceeded.

The script creates or updates users and groups, assigns Entra roles, changes PIM policy settings and writes expected validation results. Missing modules are installed automatically for the current user.

The script needs permissions to manage users, groups, role assignments and PIM policies. The signed-in account must have Privileged Role Administrator active for Entra role assignment requests. Azure Owner or User Access Administrator is needed only when `-SubscriptionId` is supplied. Some cases need Entra ID P2.

The script displays the connected tenant name, default domain and tenant ID, then requires `Y` before it makes tenant changes.

Setup always changes PIM policies for the selected Tier 0 test role and test PIM-for-Groups fixtures. Cleanup documents the Tier 0 role policy changes and does not reset them because resetting that policy could weaken the real role. Review `$Tier0TestRole` before running setup.

## Opt-in CIS baseline

CIS tenant changes are off by default. Pass `-ApplyCisBaseline` to apply them:

```powershell
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 `
  -ApplyCisBaseline `
  -ExcludeUpn '<admin-upn>' `
  -SubscriptionId '<test-subscription-id>'
```

The CIS baseline applies:

- Conditional Access policies (5.2.2.x), named `<Prefix> CIS <control> - ...`
- The allowed-countries named location
- Authentication methods (5.2.3.1, 5.2.3.5, 5.2.3.6, 5.2.3.7)
- Password protection and lockout (5.2.3.2, 5.2.3.8, 5.2.3.9)

`-ExcludeUpn` is required with `-ApplyCisBaseline`. That account is excluded from the CIS Conditional Access policies. The account must exist in the connected tenant.

Policies target the test scope group by default. `-CisCaTargetAllUsers` targets all users and must be treated as a dangerous, tenant-wide test option.

The CIS changes require delegated `Policy.ReadWrite.ConditionalAccess`, `Policy.ReadWrite.AuthenticationMethod` and `Directory.ReadWrite.All` with admin consent.

Some controls are not automated: 5.2.2.14, 5.2.3.3, 5.2.3.4 and 5.2.3.10. Control 5.2.2.11 is skipped when the Microsoft Intune Enrollment service principal is not provisioned.

## Setup state

A confirmed run creates or updates `development\test-tenant.state.json`. It records:

- managed fixture IDs
- successful changes
- the subscription ID, when supplied
- original values for reversible settings

If no state file exists, exact-name fixtures already present in the test tenant are adopted into the ledger. Keep the file until cleanup completes. The script migrates legacy state files from the repository root or old `populate.state.json` names.

`development\audit-test.expected.json` is the validation specification. It contains the expected report command and per-sheet checks. It is not a cleanup ledger.

## Other setup options

- `-Location` sets the Azure resource-group region; the default is `australiaeast`.
- `-GuestUpn` accepts an existing guest's resource-tenant UPN or email address. Without it, the guest-admin check is optional.
- `-Force` skips the cleanup confirmation, not the dedicated-tenant confirmation or safety checks.
- `-RemoveObsolete` targets only the legacy `<Prefix> Entra Active` and `<Prefix> Entra Eligible` groups. It supports `-WhatIf`.
- `$EligibleDuration`, `$ActiveDuration` and `$RenewWithinDays` remain test configuration values near the top of the script.
- `$ExpectedResultsPath` defaults to `development\audit-test.expected.json`.

## Run and validate the audit

Populate prints the exact report command. It uses the test group prefix, a test break-glass account that deliberately does not exist, and the test service-account prefix. From the repository root:

```powershell
pwsh -NoProfile -File .\Invoke-PrivilegedAccessAudit.ps1 `
  -NamingPrefix 'PIM Report Test' `
  -BreakGlassUpn 'pimreporttestbreakglass@<default-domain>' `
  -ServiceAccountPrefix 'svc'

pwsh -NoProfile -File .\development\Test-AuditReport.ps1
```

The validator reads the newest `PrivilegedAccessAudit_*.xlsx` unless `-WorkbookPath` is given. It prints PASS, FAIL or WARN for each check and exits with code 1 if a non-optional check fails. It is read-only and requires no tenant sign-in.

The setup includes a one-time manual Microsoft Entra entitlement-management step for the access-package scenario. The populate script prints the steps. The matching check is optional until the manual step is completed.

## Remove the test objects

```powershell
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 -Cleanup -WhatIf
pwsh -NoProfile -File .\development\Initialize-AuditTestTenant.ps1 -Cleanup
```

Cleanup reads the tenant, subscription, object IDs and successful changes from `development\test-tenant.state.json`. It reverses entries newest-first and saves progress after each reversal.

- `-WhatIf` lists the plan without changing the tenant or state file.
- `-SubscriptionId` is not required. Cleanup uses the subscription saved in state, and a supplied value must match it.
- `-RemoveObsolete` does not add deleted legacy groups to state-based cleanup.
- `-Force` skips the cleanup prompt but not the dedicated-tenant confirmation.

Cleanup preflight requests `Policy.Read.All` and `EntitlementManagement.Read.All`. It stops before changes when:

- A tracked object is referenced by Conditional Access or an entitlement-management catalog.
- The test resource group contains resources.

Cleanup will not fall back to deleting objects by name without `test-tenant.state.json`.

## Offline tests

```powershell
pwsh -NoProfile -File .\development\ModuleInstallation.Tests.ps1
pwsh -NoProfile -File .\development\AuditPerformance.Tests.ps1
Invoke-ScriptAnalyzer -Path . -Settings .\PSScriptAnalyzerSettings.psd1
```

The offline tests use synthetic data and do not sign in.
