# Entra Privileged Access Audit

These instructions apply to the whole repository. See [README.md](README.md) for usage and [development/PLAN.md](development/PLAN.md) for design constraints and pending decisions. Planned work is not permission to change scope.

## Boundaries

- `Invoke-PrivilegedAccessAudit.ps1` is read-only. Use read-only Microsoft Graph permissions and Azure Reader access. Support both interactive and certificate-based sign-in.
- `development/Test-AuditReport.ps1` validates a workbook against expected results offline. Keep it independent of tenant sign-in.
- `development/Initialize-AuditTestTenant.ps1` **changes tenant-wide settings** when `-ApplyCisBaseline` is used. Never run setup or cleanup without explicit authorization for a dedicated test tenant. Preserve confirmation, `-WhatIf`, the state ledger and cleanup safeguards. Do not expand the managed objects or tenant-wide exceptions without approval.
- Use synthetic data for development. Never commit or share tenant workbooks, offline exports, state files, expected results, credentials or unredacted logs. See [SECURITY.md](SECURITY.md).

## Audit design

**Collect once, evaluate locally, export once.** Optimize the number of calls, the amount of data transferred and memory use without reducing coverage.

- Preserve the bulk user query including `signInActivity`. Follow Graph's continuation links; do not replace it with per-user sign-in requests. Prefer `lastSuccessfulSignInDateTime`, falling back to `lastSignInDateTime`. Keep the existing query unless representative measurements justify a change.
- `-NamingPrefix` is essential. Include every matching group and its transitive members, even without PIM, an Entra role or Azure RBAC. These groups can grant privileges in other systems. Prefix membership alone does not classify a user as an Entra or Azure administrator.
- Index objects by stable IDs, not display names. Share membership results across Entra, Azure, Conditional Access (CA) and worksheet builders. Preserve both user and service principal memberships. Keep direct nesting, transitive membership, eligible membership and active assignments distinct.
- Skip unsupported PIM checks on dynamic groups, not membership enumeration. Ordinary permanent members do not prove PIM is enabled. Reuse eligibility schedules for members and owners; do not substitute schedules for instances.
- Reuse the authentication registration inventory for No MFA and registered methods. Only fetch managers and unrelated memberships for users whose account worksheets need them.
- Identify workload candidates from Entra roles, privileged Azure assignments and Graph application permissions before requesting credential metadata. Preserve the tenant-wide Microsoft first-party credential check. Prefer filtered reads; use a paged scan when cheaper. Distinguish service principal object IDs from application IDs.
- Keep CA documentation in the workbook. Only `-ExportConditionalAccess` should produce or replace `ca-offline-export.json`. Preserve its keys, Graph SDK object shapes and full inventory. Do not make a standard run download the full inventory just to resolve CA names.
- Build the workbook in one Excel package and save once. Preserve worksheet names, column meanings, ordering and finding IDs. Split values exceeding Excel's 32,767-character limit without losing data.

## Requests and failures

- Reuse the request, paging and batch helpers. Respect endpoint-specific limits. Graph batches allow at most 20 requests; a successful batch can contain failed or paginated items.
- Retry only transient failures and only the affected page or batch items. Honor `Retry-After` and use bounded backoff. Avoid unbounded concurrency.
- Cache successful empty results separately from failures. Never present partial, denied or unreadable data as a clean result. Surface incomplete collections in the report and console.
- Use `-PerformanceDiagnostics` to compare phase time, calls, pages, retries, cache reuse and memory. Distinguish SDK operations from network requests and synthetic results from live measurements. A representative scale check includes 10,000 users, 1,069 groups and 50,000 service principals.

## Making changes

- Run each script in a fresh `pwsh -NoProfile` process. The Graph scripts require PowerShell 7.6 or later. Keep Graph module versions aligned and pinned in both scripts. Preserve module loading order and sign-in guards.
- Use four-space indentation, opening braces on the same line and one statement per line. Keep `Set-StrictMode -Version Latest` safe. Use `Get-PropertyValue` and `Get-Path` for variable object shapes, direct access for known fields in hot loops, and `@()` when counting pipeline results. Do not add empty `catch` blocks.
- Verify new scopes in the [Graph permissions reference](https://learn.microsoft.com/graph/permissions-reference). Check both delegated and application access for the audit. Update `$RequiredGraphScopes` and the README. Only map broader permissions that cover every affected call.
- Follow [Adding a check](FINDINGS.md#adding-a-check). Use `Add-Finding`, update `$FindingReferences`, [FINDINGS.md](FINDINGS.md) and [FRAMEWORK-MAPPING.md](FRAMEWORK-MAPPING.md). Add `New-Check` expectations for new columns and findings where fixtures support them. Report every test-tenant change through `Write-Status`; failed steps must fail the run.
- Bump `$ScriptVersion` in each changed versioned script and update [CHANGELOG.md](CHANGELOG.md). Keep parameter help, examples and the README consistent with actual defaults.

## Validation

For script changes, parse all three entry points with `[System.Management.Automation.Language.Parser]::ParseFile`. Run the relevant offline tests and require zero analyzer findings:

```powershell
pwsh -NoProfile -File .\development\ModuleInstallation.Tests.ps1
pwsh -NoProfile -File .\development\AuditPerformance.Tests.ps1
Invoke-ScriptAnalyzer -Path . -Settings .\PSScriptAnalyzerSettings.psd1
```

Test changed helpers under StrictMode with representative SDK, REST hashtable and Azure Resource Manager object shapes. For performance changes, verify request counts and output contents, not elapsed time alone. Include empty results, pagination, overlapping groups and partial failures.

For authorized live validation, follow the [development test workflow](development/README.md): require setup exit code 0, run the exact audit command it prints, then run `development/Test-AuditReport.ps1`. All non-optional checks must pass. State explicitly when live validation was not run.
