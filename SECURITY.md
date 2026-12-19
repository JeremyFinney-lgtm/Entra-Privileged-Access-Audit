# Security policy

## Reporting a vulnerability

Do not open a public issue for a security vulnerability. Use GitHub's private reporting instead: on the repository's **Security** tab, select **Report a vulnerability**.

Include the script name and version (printed when the script starts), the steps to reproduce, and the impact. You should receive a response within 14 days.

## Protect tenant data

The audit output describes your tenant's privileged access and its weaknesses. Treat these files as sensitive:

- `PrivilegedAccessAudit_*.xlsx` (the report workbook)
- `ca-offline-export.json` (Conditional Access policies and the users, groups and applications they reference)
- `development/test-tenant.state.json` and `development/audit-test.expected.json` (test-tenant identifiers)

Never attach these files, screenshots of them, or console output with tenant names, UPNs or object IDs to an issue or pull request. Redact them first, or reproduce the problem in a test tenant.

## Scope of the scripts

- `Invoke-PrivilegedAccessAudit.ps1` is read-only. It requests only `*.Read*` Microsoft Graph permissions and Azure Reader access.
- `development/Initialize-AuditTestTenant.ps1` **changes the tenant**, including tenant-wide settings when `-ApplyCisBaseline` is used. Run it only in a dedicated test tenant.
- When the audit signs in as an app registration, anyone who holds the certificate's private key can read the directory as that app. Protect the key accordingly.
