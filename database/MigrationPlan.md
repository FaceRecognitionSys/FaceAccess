# FaceAccess database migration plan

The [23-table schema](../docs/DatabaseSchema.md) and [decision register](../docs/DECISIONS.md) govern implementation. The numbered files under [migrations](migrations/) reserve an order for implementation. They contain comments only and must be excluded from any migration runner until implemented and reviewed.

The [role/bootstrap procedure](README.md#bootstrap-procedure-for-a-future-authorized-run) precedes numbered migrations. The [privilege matrix](PrivilegeMatrix.md) keeps service schema and object access closed until reviewed routines and forced RLS policies are installed. The verified target baseline is `vector` 1.0.0 installed and `btree_gist` 1.7 available but not enabled.

| File | Planned scope and dependency |
|---|---|
| `0001_extensions.sql` | Verify approved versions and arrange installation of `vector` and `btree_gist` with the authorized provisioning identity. Persistent vector search stays deferred. |
| `0002_tenant_identity_and_sessions.sql` | Organization, roles, capabilities, users, credentials, sessions and refresh tokens. Establish tenant keys for subsequent tables. |
| `0003_facilities_and_entitlements.sql` | Location, zone, point, device, plan, subscription term and permission. Add XOR, date and time checks and the subscription exclusion constraint. |
| `0004_biometrics_access_and_audit.sql` | Consent, encrypted face data, access log, gate command, gate event and audit log. Add same-subject and same-point composite relationships and explicit historical FK actions. |
| `0005_notifications.sql` | Preferences, notifications and delivery events. Add source mappings, consent revisions, idempotency, timestamp and lease constraints. |
| `0006_row_security_and_grants.sql` | Enable and force RLS on all 23 tables. Define least-privilege grants and restricted tenant bootstrap paths. Keep runtime roles blocked from the new schema until validated. |

## Implementation and review

- Use four-digit numbers in ascending order and descriptive names. Choose a runner and tracking mechanism before the first application. Once a migration is applied, preserve its contents and append a new migration for corrections.
- Put table-local foreign keys, checks and indexes in the table's migration when their dependencies are available. Keep pre-security tables inaccessible to runtime roles. Include any nontransactional operations in separately reviewed steps.
- Rehearse on a disposable PostgreSQL database with synthetic data and separate provisioning, migration and runtime identities. Review forward application, a second run through the runner, interruption handling and an approved recovery procedure. Verify a backup can be restored before changing a shared environment.
- Use the [database test plan](../tests/database/README.md) as the implementation acceptance checklist. Policy, provider and production choices remain in the [decision register](../docs/DECISIONS.md).
