# Database verification plan

This directory is reserved for integration tests against a disposable PostgreSQL database. Add executable tests when the migrations are implemented. Use synthetic records and separate runtime and migration identities. Production databases and real credentials or biometric records are outside the test scope.

| Area | Planned checks |
|---|---|
| Migration lifecycle | Apply in order on an empty database, verify 23 application tables and required extensions, verify the runner skips applied versions, rehearse failure and recovery. |
| Tenant boundaries | Deny cross-tenant inserts and reads, missing-context operations and pooled context leakage. Exercise restricted bootstrap paths under real runtime roles. |
| Entitlements and deletion | Verify permission XOR, nullable checks, interval overlap, time boundaries, composite FK actions and preserved historical records. |
| Authorization concurrency | Verify refresh replay and concurrent consent withdrawal, credential reset or role revocation against command dispatch. |
| Notifications | Verify source mapping, timestamps, idempotency, opt-out, lease fencing and deduplicated receipts. |

See the [migration plan](../../database/MigrationPlan.md) and [schema acceptance criteria](../../docs/DatabaseSchema.md).
