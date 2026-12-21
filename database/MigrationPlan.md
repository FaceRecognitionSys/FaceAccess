# FaceAccess database migration plan

The [23-table schema](../docs/DatabaseSchema.md) and [decision register](../docs/DECISIONS.md) govern implementation. Only reviewed files listed in [manifest.json](migrations/manifest.json) are eligible. The manifest currently enables versions 0001 through 0008.

The [role/bootstrap procedure](README.md#bootstrap-procedure-for-a-future-authorized-run) precedes numbered migrations. The [privilege matrix](PrivilegeMatrix.md) keeps service schema and object access closed until reviewed routines and forced RLS policies are installed. The verified target baseline is `vector` 1.0.0 installed and `btree_gist` 1.7 available but not enabled.

| File | Planned scope and dependency |
|---|---|
| `0001_extensions.sql` | Ready. Verify `vector` 1.0.0 and `btree_gist` 1.7 in `public` after separate privileged provisioning. Persistent vector search stays deferred. |
| `0002_tenant_identity_and_sessions.sql` | Ready and tested on PostgreSQL 17.12. Creates organization, roles, capabilities, users, credentials, sessions and refresh tokens. Service roles have no direct access. |
| `0003_facilities_and_entitlements.sql` | Ready and tested on PostgreSQL 17.12. Creates location, zone, access point, device, plan, subscription and permission with tenant keys, permission XOR, date/time checks and the `btree_gist` overlap exclusion. Service access remains closed. |
| `0004_biometrics_access_and_audit.sql` | Ready and tested on PostgreSQL 17.12. Creates consent, encrypted face data, access log, gate command, gate event and audit log with same-subject and same-point keys, tenant-scoped proof references and historical FK actions. Service access remains closed. |
| `0005_notifications.sql` | Ready and tested on PostgreSQL 17.12. Creates preferences, notification jobs and delivery events with tenant keys, source mappings, consent snapshots, timestamp and lease checks, deduplication and historical FK actions. Service access remains closed. |
| `0006_row_security_and_grants.sql` | Ready and tested on PostgreSQL 17.12. Force RLS and install a restrictive tenant policy on all 23 application tables. Validate transaction-bound tenant context. Keep service grants closed. |
| `0007_organization_provisioning.sql` | Ready and tested on PostgreSQL 17.12. Requires privileged bootstrap `04_provisioning_routine_owner.sql`. Expose the single provisioning routine, allocate a fresh tenant context, seed four protected roles and initial capabilities, register an inactive administrator and append a success audit event atomically. |
| `0008_initial_administrator_enrollment.sql` | Ready and tested on PostgreSQL 17.12. Requires privileged bootstrap `05_initial_admin_enrollment_owners.sql`. Bind onboarding receipts to the original administrator, authorize enrollment through the provisioning service, and permit the authentication service to store exactly one validated Argon2id password and append the success audit atomically. Protect reserved onboarding evidence and serialize enrollment on the tenant authorization lock. |

Implement credential verification, administrative MFA enrollment and activation, session/refresh lifecycle and the remaining business-specific routines in later reviewed migrations. A routine rollout must test its privilege grants and any pre-context exception to the restrictive baseline with actual non-superuser identities.

**Step 43 direction approved; specification pending approval.** D15 adopts the activation-first direction from the [independent review](../docs/Step43SecurityReview.md), existing RLS policies, a single private PostgreSQL infrastructure flow relation, Argon2id/encrypted TOTP and independent verification authorities. The [finalized specification](../docs/Step43ActivationSpecification.md), [privilege matrix](PrivilegeMatrix.md#0009-activation-privilege-specification-pending-implementation-approval) and [planned acceptance tests](../tests/database/README.md#planned-migration-0009-activation-acceptance) are submitted for management review before implementation.

Planned 0009 scope, after approval: privileged owner bootstrap, data/provenance preflight, private activation flow schema/guards, credential binding and typed audit protections, reviewed versioned replacement of the original enrollment routine, scoped role grants and identity/password/TOTP claim and atomic activation routines. Keep all 23 application entities and existing RLS policies; defer directory, general login, session issuance and recovery. No migration file, manifest entry or rollout instructions are authorized by the direction alone. Manifest remains through 0008.

## Implementation and review

- Use contiguous four-digit numbers and descriptive names. Append completed files to the manifest in order. Preserve applied filenames and contents and append a new migration for corrections. Checksums cover UTF-8 SQL with line endings normalized to LF so Windows checkouts are consistent.
- Put table-local foreign keys, checks and indexes in the table's migration when their dependencies are available. Keep pre-security tables inaccessible to runtime roles. The runner batches pending transactional SQL and writes history atomically. Any nontransactional operations require a separately reviewed deployment step.
- Keep the migration history table as owner-only infrastructure, outside the 23 application tables. Preserve it in backups and avoid manual history edits.
- Rehearse on a disposable PostgreSQL database with synthetic data and separate provisioning, migration and runtime identities. Review forward application, a second run through the runner, interruption handling and an approved recovery procedure. Verify a backup can be restored before changing a shared environment.
- Use the [database test plan](../tests/database/README.md) as the implementation acceptance checklist. Policy, provider and production choices remain in the [decision register](../docs/DECISIONS.md).
