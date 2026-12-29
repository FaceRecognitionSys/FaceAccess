# Database verification plan

Use a disposable PostgreSQL cluster and synthetic records. Production databases and real credentials or biometric records are outside the test scope.

## Bootstrap integration test

Prepare a dedicated database named `faceaccess_role_test` in a disposable cluster and select it in the test libpq service profile. Connect as the authorized test cluster superuser. Execute each command only after the previous one succeeds.

```powershell
psql -X -v faceaccess_database=faceaccess_role_test -f database/bootstrap/01_create_roles.sql
psql -X -v faceaccess_database=faceaccess_role_test -f database/bootstrap/02_database_privileges.sql
psql -X -f tests/database/role_bootstrap.sql
```

The test checks the seven role attributes, ownership and membership, database and schema ACLs, default privileges on new objects, and forced RLS using a synthetic fixture. Its fixtures and test-only grants are rolled back. The bootstrap itself persists in the disposable cluster. The cluster must be isolated since roles are cluster-wide.

### Verified run

On 2026-12-21, both bootstrap scripts and `role_bootstrap.sql` passed against PostgreSQL 17.12 on loopback port 4286. The disposable server used a separate temporary data directory and SCRAM authentication. The connected server's port and data directory were checked before running any database writes.

| Check | Observed result |
|---|---|
| Roles and ownership | All seven role attributes matched the bootstrap. The migration role could assume the owner without inheriting ownership or receiving ADMIN. The five service roles lacked peer memberships and owned no relations or schemas. |
| Restricted privileges | Service roles had CONNECT without database CREATE, TEMP or grant option. Schema access was closed, and new fixture objects conferred no table, column, sequence, routine or type privileges to service roles or PUBLIC. |
| Forced RLS | The fixture owner was subject to RLS. An acting runtime role with fixture-only grants saw no rows for blank or invalid context. It saw only its tenant's row with valid context, could insert for its own tenant, and received an insufficient-privilege error for a cross-tenant insert. |
| Isolation and cleanup | The test rolled back and a catalog query found zero fixture relations left in the application schemas. The test server stopped, its temporary files and credentials were removed, and the existing PostgreSQL service remained running. |

No SQL fixes were needed. Feature-specific RLS and routine tests require the actual migrations.

## Migration runner integration results

The 2026-12-21 run used a fresh PostgreSQL 17.12 cluster on loopback port 58719, verified the connected data directory before writes, and used separate temporary bootstrap and migration credentials.

| Scenario | Observed result |
|---|---|
| Bootstrap and role fixture | Both bootstrap scripts and the existing role/RLS test passed. |
| Missing extensions | `0001` failed before provisioning. The newly created history table rolled back. |
| Privileged provisioning and rerun | Installed `vector` 1.0.0 and `btree_gist` 1.7. Repeating provisioning succeeded with both versions unchanged. |
| First migration and safe rerun | The migration login applied only `0001`. One version and checksum were recorded. An unchanged rerun reported no pending migrations. Runtime had no history privileges and no application tables were created. |
| Checksum drift | A comment edit in a temporary copy of an applied migration was rejected. |
| SQL error and transaction escape | A temporary next migration created a table then divided by zero. Neither its table nor history row persisted. Replacing the error with an explicit COMMIT was also rejected and rolled back. |
| Parallel runners | Two processes ran against a temporary manifest with one pending fixture. One applied it and the other reported no pending work. The fixture and exactly one history row persisted in the isolated database. |
| Cleanup | Shutdown was verified and temporary files and credentials were removed. The existing PostgreSQL service was still running. |

The additional migration fixtures were tested from a scratch copy and are outside the repository manifest. Tests against all 23 application tables await their migrations.

## Migration 0002 integration test

From the repository root on Windows, run with PowerShell 7.2+ and PostgreSQL 17+ binaries with the pinned extensions available.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin'
```

The harness starts a disposable cluster on an unused loopback port with generated SCRAM credentials. It verifies the server's data directory and port before writes. It runs the bootstrap and privileged extension provisioning, then invokes the runner twice as a migration login using the manifest prefix through `0002`. This prefix keeps the test usable when later migrations are enabled. The fixture in [tenant_identity_and_sessions.sql](tenant_identity_and_sessions.sql) runs transactionally. The harness stops the temporary server and removes its data and credentials.

**Verified on PostgreSQL 17.12 on 2026-12-21.** The seven table contracts, primary keys, tenant query indexes and restricted service privileges passed. The fixture rejected cross-tenant references through roles, capabilities, credentials, sessions and refresh tokens. It also checked credential shapes, partial uniqueness, token digest length and global uniqueness, session time bounds, immutable ownership, and deletion cascades. A rerun preserved the two history records, including checksums and application timestamps. Authentication behavior, credential verification and production RLS policies remain separate implementation work.

## Migration 0003 integration test

To run both fixtures and verify all 14 application tables on Windows, use the same disposable-cluster harness with the next prefix:

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 3
```

**Passed on an isolated PostgreSQL 17.12 cluster on 2026-12-21.** The harness applied and reran the prefix through `0002`, ran its identity fixture, applied `0003`, and reran the new prefix without changing any history row. The [facilities and entitlements fixture](facilities_and_entitlements.sql) verified the exact 14-table set, new columns and keys, tenant-leading indexes, service ACLs, cross-tenant foreign-key failures, immutable ownership, attribution cleanup and delete actions. It also exercised device and plan checks, the permission XOR, midnight and overnight windows, and subscription exclusion for active and suspended terms. Adjacent terms, revoked terms and overlapping terms under a distinct plan or user were accepted. Both fixtures rolled back. The temporary cluster and its credentials were removed.

## Migration 0004 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 4
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The harness applied and reran the prefixes through `0002`, `0003` and `0004`, verified each fixture, and preserved the version, checksum and timestamp of every history row. The [migration 0004 fixture](biometrics_access_and_audit.sql) checked the exact 20-table set, new primary keys and private ACLs, binary template shape, active-consent uniqueness, same-subject and same-point keys, cross-tenant proof rejection, and immutable identities. It confirmed that erasing proof, actor and subject rows detached only the nullable references, and that purging an access log or gate command preserved the dependent history. Test data was rolled back. The cluster was stopped and removed with its generated credentials. No running FaceAccess database was used.

## Later migration tests

| Area | Planned checks |
|---|---|
| Migration lifecycle | Apply in order on an empty database, verify 23 application tables and required extensions, verify the runner skips applied versions, rehearse failure and recovery. |
| Tenant boundaries | Deny cross-tenant inserts and reads, missing-context operations and pooled context leakage. Exercise restricted bootstrap paths under real runtime roles. |
| Entitlements and deletion | Verify permission XOR, nullable checks, interval overlap, time boundaries, composite FK actions and preserved historical records. |
| Authorization concurrency | Verify refresh replay and concurrent consent withdrawal, credential reset or role revocation against command dispatch. |
| Notifications | Verify source mapping, timestamps, idempotency, opt-out, lease fencing and deduplicated receipts. |

See the [migration plan](../../database/MigrationPlan.md) and [schema acceptance criteria](../../docs/DatabaseSchema.md).

## Migration 0005 integration test

Run the complete schema suite against a new loopback-only cluster on Windows:

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 5
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The suite verified exactly 23 application tables, unchanged version history on each rerun, and restricted runtime ACLs. The [notification fixture](notifications.sql) exercised both channels and disabled preferences, consent revision snapshots, cross-tenant foreign keys, event-source mismatches, lease and retry state, provider message and receipt deduplication, opt-out cancellation fixtures, retained history after source and recipient deletion, and receipt cascade on job purge. The cluster and temporary credentials were removed. Live provider calls, worker consent checks and production RLS policies were outside the database fixture.

## Migration 0006 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 6
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The full suite verified unchanged history on reruns and [forced RLS and ACLs on all 23 application tables](row_security_catalog.sql). Five authenticated non-superuser service logins [tested role and object restrictions](row_security_service.sql), including denied role switches, DDL, sequence access, helper execution and table access even with tenant settings supplied.

A separate authenticated non-superuser exercised the migrated tenant predicates using narrow [fixture-only grants](row_security_fixture.sql) and permissive policies on `location` in the temporary cluster. The [probe](row_security_probe.sql) verified accepted same-tenant reads and writes, rejected cross-tenant inserts, and confirmed that cross-tenant updates reached zero rows. It also verified denial for missing, malformed and overflowing context, stale session settings after connection reuse, both commit and rollback cleanup, and refusal to disable RLS. Audit rows remained inaccessible with a fixture SELECT grant and no permissive policy. The test cluster and generated credentials were removed. Future routines need separate authorization tests.

## Migration 0007 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 7
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The complete suite applied all seven migrations and reran each prefix, preserving migration history. The extra privileged bootstrap created the dedicated routine owner. The [provisioning fixture](provisioning_fixture.sql) verified routine ownership, PUBLIC denial, limited caller and definer privileges and installed a test-only failure trigger on the final audit insert.

| Scenario | Observed result |
|---|---|
| Successful onboarding | An authenticated provisioning login created exactly one organization, four protected roles, 14 capability bindings, one inactive initial administrator and one correlated success audit. No credential, session or refresh token was created. |
| Duplicate and invalid inputs | A duplicate normalized slug failed its unique constraint and an invalid slug was rejected. |
| Unauthorized callers | Runtime, authentication, notification and retention logins could not execute the routine. The provisioning login could neither assume its definer nor read application tables or execute the context initializer. |
| Atomic rollback | A synthetic failure on the final audit insert rejected the call. No extra organization, roles, grants, administrator or audit row persisted. |
| Tenant isolation | A request carrying an existing tenant context was rejected. Both existing synthetic tenants remained intact; the 0006 non-superuser RLS probes also passed. |
| Cleanup | The isolated server stopped and its temporary data and credentials were removed. The existing PostgreSQL service remained running. |

The tests exercise the database routine and role boundary. Platform MFA, secure credential enrollment, onboarding recovery and complete application delegation policies require later implementation and verification.

## Migration 0008 integration test

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 8
```

**Passed on isolated PostgreSQL 17.12 on 2026-12-21.** The full suite ran the earlier prefix tests before applying 0008, preserving all eight version/checksum/timestamp history records on rerun. This includes a genuine 0007 provisioning receipt created before the upgrade. The new bootstrap creates the two separate routine owners before migration application.

| Scenario | Observed result |
|---|---|
| Catalog/ACLs | Exactly 23 application tables retained forced RLS. Separate non-login definers owned the approval and enrollment routines with column-level privileges. PUBLIC execution, direct service table access, definer role assumption, account activation and unauthorized routine invocation were denied. |
| Provenance and tenant isolation | The provisioning service generated five new, explicitly bound provisioning receipts. One pre-upgrade 0007 identity also enrolled successfully. Cross-tenant user IDs, unrelated original provisioning requests, wrong approval UUIDs and requests with preexisting tenant context were rejected. Both original RLS fixture tenants were preserved. |
| Approval and replay | Missing, superseded, expired and duplicate approval IDs were rejected. A reused approval UUID across tenants failed its unique constraint. Prior successful enrollment could neither be repeated nor reapproved. A user with an existing revoked credential was denied. |
| Hash storage | Synthetic canonical Argon2id v19 PHC-shaped values were accepted. NULL, plaintext, incorrect variant, weak or excessive parameters, trailing whitespace and noncanonical base64 were rejected. Exactly three new active PASSWORD credential rows persisted with the expected synthetic values. |
| Concurrent requests | Two authenticated connections used the same valid approval. The harness observed the first transaction holding the tenant lock while the second waited on an advisory lock. After commit, the second request was rejected and exactly one credential and success audit persisted for that subject. |
| Atomicity | A test-only trigger failed the final success-audit insert after the credential write. Retry succeeded, proving no credential or consumed approval survived the failure. An explicit outer rollback followed by retry also succeeded. A stale REPEATABLE READ transaction was rejected. |
| Audit integrity and MFA boundary | An authenticated probe with test-only generic audit INSERT privileges could not forge reserved onboarding actions. All six provisioned identities remained inactive, with no MFA factors, recovery codes, sessions or refresh tokens and unchanged role/capability counts. Audit receipts contained only the prescribed correlation metadata. |
| Cleanup | The server stopped and the disposable data directory and generated login credentials were removed. The existing FaceAccess database was outside the connection path. |

The [catalog fixture](enrollment_fixture.sql), [approval tests](enrollment_authorize.sql), [authentication tests](enrollment_authentication.sql), concurrent [first](enrollment_race_first.sql) and [second](enrollment_race_second.sql) clients and [final assertions](enrollment_assertions.sql) are reusable on the disposable cluster. The PHC values are synthetic format fixtures. Password-library hashing/verification, external identity-challenge consumption, production operator/MFA proof, activation and recovery still require application implementation and tests.

<a id="planned-migration-0009-activation-acceptance"></a>

## Migration 0009 activation acceptance

**Development and isolated testing approval only.** See the [activation contract](../../docs/Step43ActivationSpecification.md), [privilege matrix](../../database/PrivilegeMatrix.md#0009-activation-privileges) and [independent review](../../docs/Step43SecurityReview.md). The tables below define the acceptance criteria. An individual case is pending unless recorded as exercised.

```powershell
python -m pip install -r backend/requirements-activation.txt
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -ActivationPython (Get-Command python).Source
```

### Consolidated database acceptance A01–A13

The isolated PostgreSQL 17.12 suite passed with Python 3.11.9, the pinned activation libraries, actual non-superuser platform/password/MFA logins and generated SCRAM secrets. The harness also reran the original bootstrap, missing-extension and extension-rerun checks, checksum drift, SQL and transaction-escape rollback, concurrent migration runners and the 0002–0008 fixtures. The harness verified the temporary server's loopback port and data directory before writes, stopped the server and removed its data and credentials. The repository contains only synthetic fixtures.

| Covered criteria | Observed evidence and remaining coverage |
|---|---|
| A01 | Completed in Step 43.3. All migration prefixes applied and reran with unchanged historical records. The legacy-factor negative migration rolled back. The catalog confirmed 23 application tables under forced RLS, one private forced-RLS flow table, 31 flow columns and unchanged preexisting RLS policy definitions. |
| A04 | Completed in Step 43.3. The [focused service-context fixture](activation_service_context.py) verified exact service grants, PUBLIC and owner isolation, verifier-only secret projections, invalid and fabricated context, reused connections, and compatibility with existing RLS. Reused earlier actual-login denial, pre-stamped/REPEATABLE READ denial and tenant-scoping evidence. |
| A02 | Completed in Step 43.4. The [focused credential fixture](activation_credential_constraints.sql) verifies nullable TOTP-only factor UUIDs, credential and supporting FK keys, invalid shapes and timestamps, envelope and key-reference boundaries, unrevoked factor limits, per-tenant UUID uniqueness across revoked rows, and immutable credential history. The harness rejected the pre-0009 revoked TOTP fixture on the named preflight constraint and preserved migration history. |
| A03 | Completed in Step 43.5. The [focused flow fixture](activation_flow_constraints.sql) verifies all 31 columns, key and index definitions, tenant and same-subject FK enforcement, malformed states and proof tuples, immutable bindings and version transitions, expired open-flow uniqueness, RLS boundaries and deletion restrictions. |
| A05 | Completed in Step 43.6a. The [focused original-binding fixture](activation_original_binding.sql) rejects missing, mismatched and malformed original receipts, credential replacement and historical credentials, unexpected role/capability changes, sessions and invalid administrator states. The post-0009 enrollment replacement retained its API, PHC bounds, atomic receipt binding and one-use behavior. Earlier verified genuine pre-upgrade receipts and legacy rebind denial remain part of A05 evidence. |
| A06 | Completed in Step 43.6b. The [focused challenge fixture](activation_identity_challenge.sql) verifies operator/evidence references, invalid digests and bindings, fixed challenge expiry, globally unique issuance, stale approval/role/credential denial, five-attempt closure, hold and one-time PASSWORD_PENDING transition. Prior competing redemption, cross-flow challenge budgeting and three-per-hour issuance-limit results remain part of A06 evidence. |
| A07 | Completed in Step 43.6c. The [focused claims fixture](activation_flow_claims.sql) verifies exact state/version changes, claim and handle binding, expired/stale result denial, password and TOTP budgets across reissues, lock progression/expiration, verifier-unavailable closure and removal of claim/digest state. Earlier actual claim-expiry, password exhaustion and activation results remain valid. |
| A08 | Completed in Step 43.6d. The [focused password-proof fixture](activation_password_proof.sql) verifies password-verifier-only result authority, exact original credential/claim, old-handle denial, elapsed lock reset, fresh proof/approval, scoped pending-factor storage and expiry, malformed envelope/UUID rejection and verified factor replacement denial. Earlier genuine Argon2id, AES-GCM and setup-claim evidence remains valid. |
| A09 | Completed in Step 43.6e. The [focused first-counter fixture](activation_first_counter.sql) verifies current/previous counter acceptance, invalid and replayed counter denial, exact factor/envelope/key binding, expired/revoked/locked state denial, atomic user/factor/flow changes, exact protected activation receipt and preservation of unrelated identity and session state. Earlier genuine TOTP, concurrent confirmation and final-audit rollback evidence remains valid. |
| A10 | Completed in Step 43.6f. The [focused concurrency fixture](activation_concurrency.py) observed 12 blocked authenticated connections across issuance, duplicate UUID, password/MFA claim, activation/hold, timeout and cleanup races. A committed claim survived abrupt worker-process exit; a real deadline elapsed before stale-result rejection and safe replacement. Earlier concurrent redemption/confirmation and cancellation-first evidence remains valid. |
| A11 | Completed in Step 43.6g. The [focused rollback fixture](activation_rollback.py) verified 13 stage-specific audit faults, explicit outer rollback, actual lock timeout and backend termination, failed/uncertain challenge and QR handoffs, authoritative flow-store failure, before/after-commit response loss and safe non-secret reconciliation. Earlier injected final-audit rollback and actual worker-crash evidence remain valid. |
| A12 | Completed in Step 43.6h. The [focused lifecycle fixture](activation_cancellation_cleanup.py) verified durable holds, terminal closure, delayed cleanup and revocation, verified factor protection, reissue gating, protected audit update/delete denial and genuine historical FK restrictions. Prior actual expiry, concurrent closure/cleanup and A03 FK evidence remains valid. |
| A13 | Completed in Step 43.6i. The [focused audit fixture](activation_audit_isolation.py) verified exact audit owner/phase and credential ACLs, typed metadata and secret-field rejection, protected receipt uniqueness, private helper isolation and no fabricated unknown-locator evidence. Earlier generic audit writer denial for all 10 reserved actions and A12 protected update/delete probes remain valid. |

A01–A13 passed on disposable PostgreSQL 17.12. This register carries forward their committed evidence. The [consolidated application register](#consolidated-application-acceptance-v01v08) records V01–V08 and their outstanding external and release gates.

### Step 43.4 focused A02 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -CredentialConstraintsOnly
```

The focused run applied the migration prefix as setup and ran the credential fixture on disposable PostgreSQL 17.12. It reused the legacy-factor preflight and the existing SQL rejection helper to verify SQLSTATEs and named constraints. Prior immutability evidence for password hashes and decreasing counters also counts toward A02. The fixture rolled back and the harness stopped and removed the cluster and temporary credentials. A03 was outside this run.

### Step 43.5 focused A03 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -FlowConstraintsOnly
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The harness applied migrations 0001–0009 once as fixture setup. The SQL fixture verified:

- All 31 column types, defaults and nullability, primary and unique keys, all seven foreign key mappings and RESTRICT actions, nine tenant-leading indexes, and forced RLS.
- Rejection of cross-tenant references and wrong same-tenant password and factor references, globally reused flow IDs and a second open flow even after the first deadline.
- Mandatory proof fields, receipt/legacy shapes, digest lengths, state and reason allowlists, paired claims, timestamp bounds, counter limits, immutable bindings, version changes and prohibited transitions. Valid structural progression and terminal closure succeeded.
- Missing tenant context returned no rows. A scoped generic writer could read only its tenant and could neither insert across tenants nor update/delete flows. The approval owner could not update another tenant's flow.
- Referenced credentials, audit receipts, users, roles and organizations resisted deletion. A rolled-back superuser fixture demonstrated dependency ordering, with terminal flow removal before credential/user removal and continued preservation of receipts and the other tenant.

The run reuses earlier proof and cancellation results for real API transitions. All fixture writes and probe grants rolled back and the temporary cluster and credentials were removed. A02 and other suites were outside this focused run. No migration changes were needed.

### Step 43.6a focused A05 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -OriginalBindingOnly
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The harness applied migrations 0001–0009 once for setup. With genuine post-0009 onboarding receipts, a successful control established eligibility. Each synthetic inconsistent-record case was isolated in a rollback subtransaction and called the activation API under the platform approval role.

| Area | Observed result |
|---|---|
| Original receipts | Missing receipts, wrong action/actor/target/outcome, mismatched provisioning or approval correlation and invalid approval timing returned DENIED. |
| Credential binding and legacy profile | Partial, null, incorrectly typed and mismatched receipt fields, missing/replaced/revoked/expired passwords, historical password rows, unknown profiles and legacy overrides of explicit receipts returned DENIED. Earlier genuine pre-upgrade receipt and legacy reissue evidence remains valid. |
| Original administrator eligibility | Changed role, protected-role status, capabilities or original creation timestamp, extra undeleted user, current and historical sessions, recovery codes, current or historically verified MFA, active/deleted user, inactive/deleted tenant and prior activation receipt each returned DENIED. |
| Post-0009 enrollment replacement | Same routine signature, owner and restricted grants confirmed. Invalid PHC envelopes were rejected. Injected failure on the final audit insert rolled back the password and receipt. Retry created the exact ID/profile receipt and a separate replay was rejected. |

No denial created an activation flow or issuance receipt. Synthetic inconsistent-record mutations rolled back, and the disposable cluster and credentials were removed. Existing held-subject, genuine legacy acceptance and immutable reissue results from the earlier suite were reused. The test for altered actor identity was adjusted to isolate actor type because the baseline audit identity trigger already prohibits the actor ID update. No implementation defect was found. No migration change or unrelated acceptance suite was required.

### Step 43.6b focused A06 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -IdentityChallengeOnly
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The harness applied migrations 0001–0009 once for setup and used genuine post-0009 onboarding receipts for two eligible synthetic tenants. The fixture called the activation API under the platform approval role.

| Area | Observed result |
|---|---|
| Platform approval | Equal, missing or nil operator/evidence references and missing enrollment approval were denied. Distinct nonnil references produced the correct issued-flow bindings and one correlated issuance receipt. |
| Challenge binding | NULL, short and oversized issue, challenge and next-handle digests were denied without state or audit changes. Unknown flow lookup did not create evidence. Correct-length digests bound to the wrong tenant, flow or purpose were denied and charged one attempt each. |
| Fixed deadline | Issuance fixed the 10-minute deadline. Rolled-back aged-row fixtures retained that interval and used the actual database clock. Redemption shortly before expiry succeeded; redemption at or just after the cutoff and after expiry denied without changing the flow. No system clock or production timeout was modified. |
| Issuance and replay | Reused onboarding UUIDs and duplicate issuance IDs while open, across eligible tenants and after terminal closure were denied. Valid redemption advanced the flow exactly once to PASSWORD_PENDING, cleared the challenge digest, set the new handle digest and identity proof, preserved the deadline and wrote exactly one success audit. Replay left state and audit unchanged. |
| Eligibility and hold | Revoking the original credential, removing an original capability or removing the approval receipt after issue prevented redemption. A platform hold closed a pending challenge and subsequently denied delayed redemption and new issuance. |
| Budgets | Five incorrect challenges in one flow charged exactly five attempts and versions, then closed it with ATTEMPT_LIMIT and one close audit. Correct challenge replay after exhaustion was denied. The prior suite's cross-flow challenge budget, issuance cap of three per hour and simultaneous redemption evidence was reused. |

The aged-row and stale-record mutations rolled back. All data and generated credentials were removed with the stopped disposable cluster. No implementation defect was found, and migration files were unchanged. Actual operator identity proof, protected delivery and production ingress remain within the separate application/provider acceptance scope.

### Step 43.6c focused A07 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -FlowClaimsOnly
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The harness applied migrations 0001–0009 once for setup. Genuine provision, enrollment and challenge APIs created the fixture flows. Scoped password, MFA and platform roles exercised one operation per fresh transaction. Synthetic proofs were used for database result-boundary checks; earlier genuine Argon2id/TOTP evidence remains valid.

| Area | Observed result |
|---|---|
| Flow and claim binding | Accepted claims/results incremented version exactly once. Wrong-phase operations, bad/missing handles or claims, stale/missing versions, wrong credential/factor IDs and a previously consumed result were denied. Competing live claims returned BUSY without state or audit changes. |
| Deadline boundaries | Password, setup and verification claim lifetimes were clipped to the flow/proof deadline. Expired claims could neither be taken over nor submit stale results. Actual deadline closure and removal of claim/digest state succeeded. Rolled-back aged-row fixtures exercised cutoffs with the database wall clock. The earlier actual 30-second expiry test was reused. |
| Attempts and subject budgets | PASSWORD and TOTP_VERIFY claims charged exactly one attempt before proof; setup claims charged no verification attempt. Recent terminal-flow counts remained in the five-minute subject budget and aged-out counts ceased blocking admission. The fifth cumulative attempt closed the flow across reissues. Five admitted bad TOTP results closed the pending-factor flow, complementing prior five-password-failure evidence. |
| Credential locks | Live locks denied claims and delayed failure results without extending the lock. Expired locks permitted claims without resetting counters. Seeded historical failure counts exercised actual failure updates with deadlines of 30, 60, 120, 240, 480 and 900 seconds, with saturation at 10 failures. A valid password result cleared failure state and rotated the handle; stale roles and revoked credentials denied late results. |
| Terminal state | Unavailable-verifier results closed the password, setup and TOTP-verification paths without charging credential failure. Attempt exhaustion and claim-timeout closure removed both digests and the claim tuple. TOTP failure never advanced the accepted counter or mutated the password's failure counter. No password hash or encrypted factor payload is stored in the flow relation. |

All focused assertions passed. Deadline aging, historical counters and inconsistent-record mutations were synthetic rollback fixtures; no server clock was changed. The temporary cluster and generated credentials were removed. No implementation defect or migration change was required. Other acceptance suites were outside this run.

### Step 43.6d focused A08 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -PasswordProofOnly
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The harness applied migrations 0001–0009 once for setup. Two genuine synthetic onboarding and challenge flows had distinct original credentials and handles. The test exercised the existing platform, password and MFA routine grants and reused previously verified real crypto and claim-lifecycle evidence.

| Area | Observed result |
|---|---|
| Password proof authority | Password claims returned only the exact tenant-bound original PHC and profile. Platform and MFA roles could not submit the password result. Another eligible tenant's real credential ID or claim was denied. A fresh lock after admission denied the delayed successful result. |
| Successful proof | A seeded, elapsed non-NULL credential lock and failure count were cleared by the exact result; the proof timestamp/deadline and rotated handle were recorded with one correlated success receipt. The original handle and another subject's handle denied setup and store. |
| Fresh approval and setup | Cross-subject setup claims and locators, missing or invalidated original approval, and aged proof/setup deadlines denied factor storage. An unrevoked pending factor or verified factor already present prevented replacement. Prior wrong-claim/version and no-takeover tests remain part of A08 evidence. |
| Factor envelope and UUID | NULL/nil UUID, duplicate UUID retained in revoked history, NULL/truncated/oversized envelope, unsupported header version or algorithm, inconsistent wrapped length and invalid key reference were rejected by the scoped store path. Rejected calls left the original claim and credential state unchanged. Earlier real AES-GCM tag and context-binding rejection tests cover cryptographic verification outside the database. |
| Pending factor and expiry | Exact setup created one same-subject encrypted TOTP row with the supplied factor UUID, proof-clipped expiry, NULL enrollment and counter, and a binding audit receipt. A verification claim returned exactly that factor's encrypted snapshot, and an expired pending factor was denied even while the flow's proof remained fresh. Consumed setup could not replace the pending factor. |

All stale-state/age mutations rolled back, and the temporary cluster and generated credentials were removed. No implementation defect or migration change was required. A09 confirmation and application/provider acceptance remain separate.

### Step 43.6e focused A09 run

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -FirstCounterOnly
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The harness applied migrations 0001–0009 once for setup. Two independently provisioned synthetic subjects advanced through the real onboarding and claim routines. The finalizer was exercised under the MFA-verifier role using synthetic counter results and envelope snapshots; prior actual TOTP verification and atomic audit-failure evidence were reused.

| Area | Observed result |
|---|---|
| Counter window | The current counter activated one original administrator; the immediately previous counter activated the other. Each counter was checked against the committed receipt time. Future, older, negative and missing counters were denied. |
| Exact factor/result binding | Wrong or missing factor IDs/UUIDs, the same subject's password credential ID, mismatched or malformed envelope fingerprints, wrong or missing key references, incorrect handles, stale versions and wrong/missing claims were denied without protected state changes. |
| Fresh eligibility | Expired verification claim, password proof or flow, revoked/expired original password or factor, newly locked factor, previously activated user, changed original capabilities and a prior protected activation receipt each caused denial. Aged-row and inconsistent-state mutations were rollback fixtures. |
| Atomic activation and receipt | Each successful result committed exactly one user activation, first accepted counter, matching factor enrollment/use and user-update timestamps, reset elapsed factor lock/failure state, cleared expiry, consumed claim/digests and wrote one exact SYSTEM success receipt with the bound IDs and counter. Whole-row comparisons preserved other fields, original passwords, roles, capabilities, sessions, refresh tokens and the other tenant's state. |
| Replay and duplication | The exact consumed result and a later counter could not reopen the completed flow. New issuance was denied for an already activated original subject. Earlier concurrent confirmation and final-audit rollback results established serialization and failure atomicity. |

All focused assertions passed. No implementation defect or migration change was required. Fixture mutations rolled back and the temporary cluster, test data and generated credentials were removed. Remaining concurrency and operational acceptance cases are tracked under A10–A13 and the provider verification criteria.

### Step 43.6f focused A10 run

```powershell
# Use Python 3.11 with the pinned Psycopg driver from backend/requirements-activation.txt.
python -m pip install 'psycopg[binary]==3.3.3'
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -ConcurrentActivationOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 using disposable PostgreSQL 17.12, Python 3.11.9 and Psycopg 3.3.3. The harness applied migrations 0001–0009 once for setup and created distinct authenticated non-superuser provisioning, authentication, platform, password and MFA test logins with temporary SCRAM credentials. Concurrent API calls used separate backend sessions. The test checked `pg_stat_activity`, `pg_blocking_pids` and matching advisory lock keys in `pg_locks` before releasing each leader transaction. In total, it observed **12 blocked connections, 11 advisory-lock waits and one transaction-ID wait**.

| Observed interleaving | Result |
|---|---|
| Competing issuance for the same tenant | The second issue waited on the tenant advisory lock; one flow and issuance receipt committed. The uncommitted leader was invisible to the observer. |
| Duplicate UUID across two eligible tenants | The second issuer held its own tenant advisory lock and waited on the conflicting transaction ID. The first committed the globally unique flow; the losing tenant had no new flow. |
| Competing password success and failure results | Two waiting result connections retained no authority after the first proof committed. Only its handle rotation and success receipt persisted; the losing failure left the credential counter at zero. |
| Competing setup and verification claims | Each MFA claim race serialized on the tenant lock. The leader's exact claim/version committed and the follower returned BUSY; setup charged no verification attempt and the first verification claim charged one. |
| Activation-first and hold-first | Activation committed ahead of both waiting cancellation and hold requests, which were denied. The platform status returned ACTIVATED. In the reverse hold-first race, the waiting verifier was denied and the factor remained unverified. Prior cancellation-first and competing real TOTP verification results were reused. |
| Abrupt worker exit and actual claim expiry | A separate authenticated process committed its TOTP claim and exited abruptly; its database connection disappeared while the claim persisted. A competing claim and premature timeout were denied. The test waited for the actual database 30-second deadline without altering timestamps. Expired-claim takeover, late result and issue-before-terminal requests were denied. |
| Timeout, cleanup and replacement | The timeout leader committed before waiting stale-worker and premature-issue requests, which were denied. A separate cleanup leader revoked the old pending factor before the waiting fresh issue committed. The new flow had fresh evidence/UUID and no inherited claim or factor. The resumed old worker could advance neither flow, while the replacement's legitimate confirmation activated once and preserved the revoked factor. |

No implementation defect or migration change was required. A09 and the other acceptance suites were outside this run. The temporary cluster stopped and its data and generated credentials were removed.

### Step 43.6g focused A11 run

```powershell
python -m pip install -r backend/requirements-activation.txt
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -RollbackReconciliationOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 with disposable PostgreSQL 17.12, Python 3.11.9 and the pinned activation libraries. Migrations 0001–0009 were applied once for setup. The suite reused the authenticated service connections, genuine onboarding routines and synthetic cryptographic/provider fixtures. Test-only faults were installed exclusively on the disposable cluster.

| Area | Observed result |
|---|---|
| Stage-specific audits | Injected 13 audit failures covering issue, successful/bad challenge redemption, password claim/success/failure, TOTP setup/verification claims, pending factor store, TOTP failure, closure, hold after closure write and factor cleanup. Each mutation failed and the full committed tenant snapshot remained identical. Previously committed claims were abandoned through authorized closure; earlier final-activation audit rollback evidence was reused. |
| Explicit rollback and interruption | Outer rollback after successful issuance, password claim and finalization SQL left the original committed state intact. A real five-second advisory lock timeout and actual backend termination before claim commit left no partial claim or receipt. An unavailable connection failed closed. |
| Failed delivery and state store | Challenge acknowledgement failed after redemption; the platform reconciled and closed the consumed handoff. A simulated lost local QR handoff after committed factor storage denied redisplay and required fresh issue after closure/cleanup. A test-only authoritative PostgreSQL flow-update failure rolled back the pending-factor insert and returned no seed. An unavailable key-custody fixture closed setup without creating a factor. |
| Uncertain outcomes | Response loss was injected inside the real transaction before commit and at the adapter boundary after a real commit. Issue reconciliation distinguished rolled-back and committed outcomes, with no accidental challenge delivery. Committed redemption, password proof and TOTP store could be reconciled without recovering a handle/seed; each lost handoff required terminal closure. |
| Uncertain successful activation | Actual password and TOTP worker verification committed one activation before simulated response loss. Exact flow status returned ACTIVATED; replay failed and exactly one activation receipt remained. |
| Protected reconciliation | Authorized exact-status reads preserved committed state and returned no digests, claim ID, PHC, ciphertext, key reference, seed or token. Wrong-tenant lookup denied. The adapter suppressed synthetic private SQL diagnostics while preserving exact correlation and SQLSTATE. |

The lost-response and local QR delivery cases are isolated boundary simulations; the production transport/provider and protected browser delivery checks remain pending in V01–V08. No implementation defect or migration change was required. The temporary server stopped, and its test data and generated credentials were removed. Other acceptance suites were outside this run.

### Step 43.6h focused A12 run

```powershell
python -m pip install 'psycopg[binary]==3.3.3'
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -CancellationCleanupOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 on disposable PostgreSQL 17.12 with Python 3.11.9 and Psycopg 3.3.3. Applied 0001–0009 once for setup on each isolated run. Reused authenticated service fixtures, genuine onboarding and prior actual expiry and concurrency results.

| Area | Observed result |
|---|---|
| Durable holds | Standalone hold blocked fresh issue; incorrect subject/hold locators and duplicate hold were denied. Holding a live flow closed it immediately, denied late confirmation and verification, and kept reissue blocked after cleanup. |
| Closure and cleanup | Premature deadline/claim-timeout and invalid operator closure denied. Manual cancellation without factor returned NO_FACTOR without revocation evidence. A test-only aged flow exercised deadline closure and denial of late results before cleanup. Live/wrong-tenant/unknown cleanup denied; exact terminal factor revoked once, repeated cleanup preserved timestamp and audit count. Reissue denied before cleanup and allowed after cleanup only for an unheld subject. |
| Verified factor protection | Genuine activated factor could not be revoked, including an intentionally inconsistent synthetic terminal flow referencing that factor. Verified credential state remained unchanged. |
| Protected evidence | A real non-superuser retention probe received fixture-only broad grants and permissive policies. Existing restrictive policies denied update/delete of original, activation and hold receipts across four subjects, while generic control rows could be updated/deleted. Historical rows remained identical after rollback. The first run's generic update failed because the probe lacked EXECUTE on the audit CHECK helper; the fixture grant was corrected and the rerun passed. All probe grants/policies were removed. |
| Historical FK restrictions | Actual retained held and expired flow references denied deletion of the original password, pending factor, provisioning receipt and password enrollment receipt (eight FK violations). Reused A03 comprehensive FK mapping and deletion evidence. |

The aged deadline and inconsistent-terminal cases were explicit disposable fixtures; earlier A07/A10 evidence covers actual elapsed claim expiry and transaction interleavings. No implementation defect or migration change was required. Both temporary clusters stopped and their data and generated credentials were removed. Other acceptance suites were outside this run.

### Step 43.6i focused A13 run

```powershell
python -m pip install 'psycopg[binary]==3.3.3'
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -AuditIsolationOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 on disposable PostgreSQL 17.12 with Python 3.11.9 and Psycopg 3.3.3. Applied migrations 0001–0009 once per isolated run. Genuine onboarding and activation routines executed under separately authenticated service logins. Direct owner-policy probes used SET LOCAL ROLE from the disposable cluster owner, with valid transaction-local context and rollback; no LOGIN or service grants were added to the non-login definers.

| Area | Observed result |
|---|---|
| Audit authority | Verified exact audit INSERT column grants for all five writer owners, no eligibility INSERT or owner UPDATE/DELETE table grant, and 108 owner/action/phase combinations with positive controls and SQLSTATE 42501 denials for unauthorized owners. Tested all ten reserved actions, three claim kinds and five failure phases, plus 18 forged database-principal denials. Reused earlier generic-writer and A12 evidence protection results. |
| Required metadata and secret isolation | Genuine receipts for all ten actions had only the prescribed keys, correct authenticated service principal, actor and correlation shape. The database rejected 324 malformed or secret-bearing metadata inserts with SQLSTATE 23514, including missing/non-null-required fields, invalid scalar types/values, invalid or missing principal, and extra hash/digest/ciphertext/key/fingerprint/seed/OTP/token keys. |
| Protected duplicates | Four SQLSTATE 23505 denials for repeated issue correlation in the same and another tenant, repeated hold and repeated activation even with fresh correlation UUIDs. |
| Credentials | Verified exact SELECT and UPDATE column ACLs for six owners, tenant/type-scoped credential visibility, forbidden secret reads and immutable hash writes. Positive password-result and pending-TOTP updates succeeded only on their permitted credential types; verified/revoked-factor update attempts affected zero rows. All owner mutation probes rolled back. |
| Private eligibility helpers | Exact EXECUTE ACLs checked for four eligibility helpers against six owners and five actual service identities. Twenty direct helper calls by the authenticated service identities denied with SQLSTATE 42501. Eligibility owner had no tenant initializer grant. |
| Unknown locator | Eight operations against both an unknown flow in an existing tenant and a nonexistent tenant returned DENIED with no secret payload. Global audit, flow and credential counts remained unchanged. |

The first run passed with 247 malformed/secret metadata denials; the expanded run passed with 324 and added scalar/principal, cross-tenant duplicate and direct helper probes. Both temporary clusters stopped and their data and credentials were removed. No implementation defect or migration change was required. The focused A05–A13 subdivision is complete. The A04 result is recorded below. V01–V08 in Step 43.7 and production approvals are still open.

### Step 43.3 focused A04 run

```powershell
python -m pip install 'psycopg[binary]==3.3.3'
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -ServiceContextOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 on disposable PostgreSQL 17.12 with Python 3.11.9 and Psycopg 3.3.3. Applied migrations 0001–0009 once per isolated run. Reused A01 policy-definition and migration lifecycle evidence, the 0006 behavioral baseline, and the exact binding, credential and helper isolation evidence from earlier activation tests.

| Area | Observed result |
|---|---|
| Routine permissions and roles | Verified 18 exact signatures and caller grants (15 activation and three onboarding), fixed definer configuration, and exact service memberships. Eight separately authenticated service identities received 126 unauthorized routine denials. Role switches, direct credential/flow/audit access and mutation, tenant initializer, sequence and DDL access denied even with a fabricated current transaction stamp. |
| PUBLIC and owners | No PUBLIC database, schema, application relation/sequence, helper/routine or result-type access. All six activation owners were non-login, non-bypass roles with no table/sequence ownership or residual schema CREATE and a single SET-only membership granted to the trusted DDL owner. |
| Credential projections | Wrong handles and wrong-tenant bindings denied without credential payloads. A valid password claim received only its exact original hash. Only a valid MFA verification claim received its bound encrypted factor and key reference. Setup, storage and platform status exposed neither verifier. A13 covered audit-field and eligibility-helper isolation. |
| Tenant context and pooled connections | Missing, malformed, overflowing and mismatched settings exposed no private-flow rows. Platform entry rejected fabricated same-transaction context, and stale prior-transaction settings did not authorize mismatched locators. Fresh, correctly bound calls succeeded on the same connection after commit and rollback. Cross-tenant private-flow writes affected zero rows. |
| Existing RLS | Confirmed the 23 original app tables retain forced restrictive tenant policies. The migration 0009 eligibility reader could see only its tenant's organization metadata through the existing tenant predicate, without adding fixture privileges or policies. |

The first run stopped on a test-only quoted bigint alias in the typed unauthorized-call probe. After correction, all focused assertions passed. Both disposable clusters stopped and their data and generated credentials were removed. No implementation defect or migration change was required. Database acceptance A01–A13 is complete. Step 43 remains open for application and provider acceptance in 43.7 and separate production decisions.

### Database acceptance

| ID | Scenario | Required result |
|---|---|---|
| A01 | Fresh prefix, upgrade and migration lifecycle | Run 0001–0008 as the verified baseline, then 0009 as the migration login after its reviewed privileged role bootstrap. Compare version/checksum/applied_at prefix exactly and rerun; inject migration failure and verify DDL/history atomic rollback. Confirm 23 application tables in faceaccess, one new infrastructure relation in faceaccess_auth_internal, existing history table and no other table added. Existing policies from 0006/0008 retain identical definitions; only approved additive owner and reserved-action policies plus forced RLS on the private flow relation. No directory exception. |
| A02 | Credential schema and shape guards | Check nullable mfa_factor_id TOTP-only, tenant uniqueness including revoked rows, same-subject credential UQ/FKs, existing keys/date/shape/indexes. Reject pending non-null enrollment/counter, mismatched NULL pairs, missing pending expiry, invalid factor UUID/type, malformed or oversized envelope/key ref, immutable type/hash/creation/seed/key/factor changes, revoked-row revival, counter decrease/NULL reset or enrollment rewrite. A legacy TOTP row with unknown binding must abort 0009 preflight safely. |
| A03 | Flow schema and referential integrity | Verify every column type/null/default, PK and globally unique flow UUID, all same-tenant FKs and same-subject password/factor FKs; reject same-tenant different user, cross-tenant credential/audit/role references, same password/factor IDs, missing/invalid evidence/profile/legacy provenance, equal operator IDs, digest length, invalid status/claim/reason, partial NULL tuples, bad dates, prohibited transitions or nonmonotonic version/counters. One open flow subject even if its deadline passed; terminal flow cannot be changed/deleted by service or generic writer. Verify explicit RESTRICT deletion and the documented future cleanup ordering. |
| A04 | Exact service ACLs and context | Exercise separate real non-superuser platform, password, MFA and existing service logins. Verify exact named routine execution, no role escalation/peer SET, DDL, schema/sequence/helper/direct table access or PUBLIC execution; all new owners non-login/no bypass and no residual CREATE. Check eligibility metadata only, password hash only from valid password claim, ciphertext only from valid MFA claim, no cred secrets for platform/status/audit. Missing, malformed, overflowing, stale, fabricated context and connection reuse fail closed. Exact flow locator/digest required. Cross-tenant reads/writes and wrong subject fail; existing RLS still passes baseline checks. |
| A05 | Original credential receipt and legacy binding | Existing genuine 0007 and 0008 onboarding artifacts before upgrade; new post-0009 enrollment with explicit ID/profile in audit. Accept exact original sole password and authorized documented legacy provenance/profile only. Reject wrong action, target, approval UUID, metadata type/partial fields, mismatched password row, multiple historical credentials, revoked/expired credential, changed role/capability, extra user, missing/ambiguous provenance, unknown profile, current/previous sessions, existing verified MFA and held/activated/suspended/deleted original subject. Verify new 0008 routine still one-use, same signature, grants, PHC bounds and rollback. No rebind across new flow issuance. |
| A06 | Identity challenge and platform approval | Distinct verified operator references (test application actual identities separately), fixed expiry, one-use challenge with purpose/tenant/flow digest. Wrong binding, invalid digests, expiry boundary, concurrent redemption, duplicate issue UUID, attempts and issuance limit, stale original credential/role, missing approval and prior hold deny. Only one transition creates PASSWORD_PENDING, clears challenge and issues bound handle digest. Old challenge cannot be redeemed after success. |
| A07 | Flow state, claims and budget | Verify allowed transitions and exactly one increment per mutation; admitted PASSWORD/TOTP claims charge before proof; setup claim one per flow. Test wrong phase/handle/claim/version, competing claim, expired claim/no takeover, deadline/proof boundary and stale result; only exact result can advance, all invalid paths deny. Test wrong-password and wrong-TOTP result updates durable counters and role/lock revalidation; locked hits do not extend or reset, admitted attempts and issuance conservatively count across reissues; exhaustion closes. Verify no hash or ciphertext stored in flow rows and digests cleared on terminal. |
| A08 | Password-proof and pending factor | Only password verifier can record exact claim result for immutable current credential. Password success rotates handle, records proof/deadline, clears failure lock; old token denies. No platform/MFA caller can record password success. Setup requires fresh password/approval, no unrevoked existing TOTP, generates pending row with exact UUID/encrypted envelope, expiry clipped to proof, both enrolled_at/counter NULL. Different subject, stale proof, wrong setup claim, mismatched envelope/factor and expired pending row rejected. No verified factor replacement. |
| A09 | First-counter activation | Authorized independently committed challenge/password proof plus bound pending factor, matching envelope fingerprint/key ref and verified current or previous counter → exactly one committed eligible app_user activation, counter/enrollment/use timestamp, expiry cleared, closed flow with cleared secrets/claim, protected success audit. No role/capability/session/refresh/password mutation. Deny wrong/missing factor, invalid/future/old/negative counter, expired proof/claim/flow, revoked/expired password/factor, already completed or prior activation. Subsequent exact attempts cannot reopen flow or reuse counter. |
| A10 | Actual concurrent interleavings | Use separate authenticated concurrent DB connections and observable tenant advisory lock wait. Same challenge, password result or MFA claim/confirmation cannot commit twice. Hold/cancel commits before delayed verifier result → denied, no activation. Valid activation commits first → status ACTIVATED, cancel/hold refuses to undo it. Simulate worker crash after claim, expire and close, then resume old worker: cannot advance old or new flow. Replacement only after terminal old flow/pending-factor cleanup and new approval/UUID. Concurrent issue and duplicate flow IDs rejected. |
| A11 | Rollback and unknown commit | Inject test-only failure in final audit after factor/user/flow writes; verify all three roll back while earlier committed claim remains bound, no outcome or token returned. Explicit outer rollback, lock timeout, aborted claim, failed mint/QR delivery, DB/store failure and uncertain successful commit; platform reconciliation by exact known flow cannot expose digests/hash/seed or repeat consumed response. Abandon old claim on definite failure, expiry/close then new independent approval. Inject audit failures during issue, redemption, claims/results/closure; no committed unlogged successful transition. |
| A12 | Cancellation/hold and cleanup | Durable hold with and without current flow blocks all new initial activation and late results; no hold-release in 0009. Manual cancel/actual expiry terminalizes flow immediately; pending factor not usable even if cleanup delayed. Cleanup only exact terminal unverified row, revoke once, no verified-factor revoke; no new flow until prior factor closed. Generic update/delete of original/activation/hold evidence denied. Tenant-deletion/credential lifecycle test denies premature delete through FK RESTRICT; future ordered cleanup only after approved retention. |
| A13 | Audit and role isolation | Attempt forge every reserved success/failure/action from generic audit writer and unrelated authorities; deny owner/phase mismatches, missing/non-null/type metadata checks, duplicate issued flow or one activation/hold per org. Check action-specific grants, no secrets (including digests/fingerprint) in receipts, no audit rewrites. Credential SELECT/UPDATE column policies guard lookup vs result owner; eligibility metadata helper inaccessible to callers and cannot read secrets. Unknown locator causes no fabricated tenant audit or new DB row. |

### Step 43.7a isolated approval and browser run

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -ActivationBrowserOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 with Python 3.11.9, disposable PostgreSQL 17.12, FastAPI 0.168.4 and Uvicorn 0.58.0. The harness applies migrations 0001–0009 and gives provisioning, enrollment, platform, password and MFA calls separate real test logins. The [focused test](activation_browser_integration.py) starts a dedicated loopback TLS application, verifies its certificate from the client and stops both servers. Local identities, keys, passwords, contacts and sponsor/appointment assertions are generated test fixtures. The provider performs actual Argon2id and TOTP verification and consumes approvals and mailbox messages once. It establishes local control behavior with synthetic identities, with no external production assurance claim.

| Boundary | Observed results |
|---|---|
| V01 independent approval | Wrong password/OTP, repeated operator OTP, missing operator authority, duplicate and self-approval, stale MFA, wrong purpose, unverified delivery recipient, invalid legacy pair and changed enrollment binding denied. Two separately authenticated authorized operators produced purpose-specific decisions for the exact appointment. The consumed decisions and delivered enrollment handoff could not be reused. The approver could not read the applicant mailbox. |
| V01 initial enrollment | The provisioning identity recorded 0008 authorization before protected delivery. A distinct enrollment identity created the original Argon2id credential using the scoped handoff. Wrong tenant and ticket replay denied. Enrollment and activation used different one-time handoffs. |
| V02 browser and tokens | Real HTTPS POST tests verified required Origin and CSRF request header, JSON-only bounded input, no CORS, no-store/no-referrer headers, malformed and wrong-tenant/flow denial, query-string denial and one-time redemption. The handle was returned only in a Secure, HttpOnly, host-only, SameSite=Strict cookie with bounded age. Password proof rotated it, the stale cookie could not set up MFA, and successful code confirmation cleared it. An independent digest serialization vector passed with separate challenge and handle domains. |
| V02 lost handoff | An injected local delivery failure caused known challenge closure. A render error after pending-factor commit returned a generic denial with no QR or seed, recorded only an operation and locator for independent reconciliation, and denied QR redisplay. Fresh platform approval closed the known flow and the MFA verifier revoked the exact pending factor once. |
| V05 local QR | Two concurrent HTTPS setup requests returned one PNG and one denial. The PNG matched a QR generated from the exact committed encrypted factor, with no external QR service. Repeat setup denied. A browser-route smoke test rejected a caller-supplied counter field, verified a genuine code and denied its replay. |
| Existing worker regression | The focused A11 run with `-RollbackReconciliationOnly` passed, including 13 audit fault injections, lost handle/QR responses, transaction rollback and uncertain commit. Other A01–A13 results were reused. |

The [HTTPS factory](../../backend/activation_browser.py) is opt-in and uses a dedicated origin. It accepts JSON POSTs at `/activation/enroll`, `/activation/redeem`, `/activation/password`, `/activation/totp/setup` and `/activation/totp/verify`. Send the exact Origin and `X-FaceAccess-Activation: 1` from that origin. All requests use the organization and a correlation UUID in the JSON body. For enrollment the UUID names the 0008 approval. Subsequent requests use the activation flow UUID. Keep the opaque handle in the cookie and display the local QR from the no-store PNG response. The isolated runner disables proxy-header trust and URL access logging. The tests inspect wire headers and responses over TLS. Full browser user-agent deployment behavior remains outside this run. See the [OWASP CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) and [MDN host-only cookie rules](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie).

The approval and enrollment interfaces are trusted entry points. The browser never supplies operator permissions, independently verified identity or application access proof. Single-instance enrollment grants are bounded, purpose-bound and consumed before credential creation. A lost or uncertain result requires separate reconciliation and fresh approval where eligible. PostgreSQL continues to enforce one original credential and authoritative activation state.

**Open evidence:** external IdP MFA/authority, sponsor/applicant proof and legacy attestation, independent delivery-provider assurance, and production deployment are pending. The [43.7b run](#step-437b-isolated-runtime-run) covers local custody, admission, clock and worker boundaries using separately scoped processes. External KMS and trusted-provider assurance remain open. Expanded logging and protected end-to-end failure coverage remain 43.7c work. The HTTPS test combines the clients in one isolated process and does not prove deployed workload isolation. No paid subscriptions, production credentials, migrations or production memberships were used. The existing FaceAccess database was untouched.

### Step 43.7b isolated runtime run

```powershell
python -m pip install -r backend/requirements-activation.txt
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -ActivationRuntimeOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 on Python 3.11.9 and disposable PostgreSQL 17.12 with the pinned activation dependencies. The [focused runner](activation_runtime_integration.py) uses migrations 0001–0009, genuine test service logins, actual worker processes, a local custody process and a shared coordinator. It reuses A01–A13 and 43.7a evidence for existing PHC/profile, original binding, budget, factor/QR, rollback and receipt rules.

| Scope | Observed result |
|---|---|
| V03 resource bounds | Invalid PHC type, weak/excessive parameters, malformed canonical encoding and oversized password input denied. Real admitted unknown requests used the actual dummy verifier under the shared reservation and returned the same result as wrong passwords. Two concurrent maximum 256 MiB, 10-pass, 8-lane verifications completed. The test observed both claims committed and both respective PostgreSQL connections idle, with no open transaction during KDF. The coordinator caps aggregate KDF workspace at 512 MiB and 16 lanes and admits no queued KDF requests. Process overhead is additional. |
| V04 shared admission | Checked source/network, candidate tenant and global budgets across scoped clients, wrong-stage/source denial, a shared two-slot password/enrollment KDF limit, confirmed worker exit release, unavailable coordinator denial and full 300-second cold-start recovery using an injected monotonic clock. The isolated profile permits 30 per source in 300 seconds, 100 per tenant in 60 seconds, 300 total in 300 seconds and at most eight simultaneous reservations. Closed channels fail closed. |
| V04 outage and restart | Actually stopped the disposable DB, observed a worker fail closed, restarted it and compared durable claim, version and credential failure count. A separately spawned replacement password worker could not take over the outstanding claim. The coordinator kept its rate ledger across worker restart. Existing A10–A12 evidence covers stale-result and terminal reconciliation. |
| V05 custody | A separate local AES-GCM wrapping process held the test master key. Verified the canonical envelope and AAD independently, fresh seed/nonce/wrapped material, wrong key reference, tenant/user/factor swap, tamper and provider-outage denials. Only the MFA worker held the private custody endpoint. Killing that provider denied factor setup. 43.7a supplies one-time local QR and abandonment evidence. |
| V06 time and replay | Current and previous codes passed in library checks. Future, older and injected ambiguous matches were rejected. The clock checker rejected reference skew, latched a backward local wall-clock jump and denied setup on simulated six-second reference drift. A genuinely verified previous counter expired during an observed PostgreSQL tenant advisory-lock wait and did not activate. A subsequent healthy flow activated with a genuine code and denied replay. |
| V07 workload portion | Separate platform, two password and MFA worker PIDs used separate pools with scoped SCRAM credentials. Child processes inherited only their assigned private OS channel handles; the launcher omitted the harness-wide credential-file environment reference. Bounded JSON IPC uses role-specific operations and fixed trusted ingress source for the local run. Peer operations and arbitrary custody use were denied by the worker interfaces. A04/A13 carry forward actual DB grant and audit restrictions. |

| Argon2id observation | Elapsed milliseconds | CPU milliseconds | Peak process working set |
|---|---:|---:|---:|
| Warm dummy, median of three | 130.0 | — | — |
| Wrong target password, median of three | 152.6 | — | — |
| Concurrent maximum requests, one per password process | 964.4 / 1170.0 | 5281.2 / 5062.5 | 299.6 / 299.4 MiB |

These measurements include the worker round trip and were taken on the local development host. CPU time sums time across process threads. The small sample compares behavior and sizes the isolated fixture; it cannot establish production timing indistinguishability, capacity or safe rollout parameters. The first restart attempts exposed test-fixture call syntax and Windows captured-output inheritance problems. Both were corrected. The successful run verified restart with detached subprocess output, and the disposable clusters and generated credentials were removed.

**Still open:** Real provider and external clock assurance, production KMS/HSM policy and recovery, representative KDF/limiter calibration, and OS/network credential isolation are release blockers. Private inherited handles and separate SCRAM identities prove the local process boundaries exercised here. Processes share a test OS account. The [43.7c run](#step-437c-isolated-end-to-end-run) records the composed gateway and local failure/redaction evidence. Production claims are outside this fixture. No existing FaceAccess database, migration, production membership or external account was changed.

### Step 43.7c isolated end-to-end run

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 9 -ActivationEndToEndOnly -ActivationPython (Get-Command python).Source
```

Passed on disposable PostgreSQL 17.12 on 2026-12-22. The [end-to-end fixture](activation_end_to_end.py) starts a dedicated loopback HTTPS process with no database login, custody endpoint or privileged control endpoint. Enrollment, platform, password and MFA processes use separate SCRAM logins and connection pools. A trusted provisioning control uses the 0008 routine and delivers an enrollment grant only after the separate credential writer installs its digest. Privileged issuance, hold, status, expiry, cancellation/reconciliation and cleanup use private control channels outside HTTPS. QR rendering occurs in the MFA worker after factor commit. The gateway receives the rendered PNG through its limited image operation. The regular application still does not mount activation.

| Boundary | Directly observed in 43.7c |
|---|---|
| Complete protected activation | Authenticated two local operators with real passwords and TOTP, used independent fixture appointment and delivery, enrolled the original password through HTTPS and 0008, redeemed challenge, rotated the handle, and delivered a one-time QR using the encrypted factor. Restarted the HTTPS process on the same origin after password proof and continued from committed PostgreSQL state. |
| Authority isolation | Browser-side enrollment client could not install a grant. Platform browser channel could neither issue activation nor query control status. Password client could not finalize TOTP. MFA browser channel could neither retrieve the raw seed, clean up a factor, nor execute SQL. The worker processes used private inherited handles on one test OS account. Prior A04/A13 and 43.7b supply database, role and custody isolation evidence. |
| Duplicate and access checks | Two concurrent HTTPS submissions of the same OTP produced one success and one denial. Exact control status confirmed one active original user and one protected receipt. Successful confirmation returned an empty response and expired the activation cookie. Session, refresh-token, access-log and gate-command counts stayed zero. Protected dashboard, session and gate routes were absent on the dedicated application. |
| Hold, expiry and cancellation | A durable hold closed a flow with a pending factor. The stale browser cookie/code could not progress it, and the independent MFA control revoked the factor. A test-only aged challenge was denied through HTTPS and terminalized through platform expiry. An injected final audit failure rolled back activation, followed by separately approved reconciliation/closure, late-code denial and cleanup. A freshly approved replacement used a new challenge. |
| Provider failure | The local identity provider outage denied issuance through control. Killing the custody process denied setup after a fresh password proof. The prior runtime suite exercised DB outage/restart, admission cold start and clock fault handling; A10–A12 exercised stale worker results, interim cancellation, and commit uncertainty across database transitions. |
| Redaction | Generic HTTPS denial, empty success payloads, minimal incident records and non-secret status verified. Scanned the captured HTTPS and worker logs, the disposable PostgreSQL log and the applicable tenant audit metadata for generated password, credential hash, challenge/ticket/handle, factor-seed/ciphertext and synthetic personal-data markers. The fixture uses parameter-free, terse SQL diagnostics and disables HTTPS access logging. No markers were found in the scanned diagnostic surfaces. |

The first end-to-end attempt reached the final log scan but had omitted the test worker-log capture hook. The corrected run passed all assertions. The focused 43.7a browser regression and 43.7b runtime regression were also exercised after splitting the enrollment and browser/control channels. The 43.7c run reuses previously verified transaction races and before/after-commit response-loss fixtures. Its deadline case ages a disposable row deliberately. Platform and custody outages are controlled local failures. External provider logs, production telemetry exports and OS/network isolation are outside this evidence.

### Consolidated application acceptance V01–V08

A01–A13 are summarized in the [database acceptance register](#consolidated-database-acceptance-a01a13). The existing [V checklist](#actual-application-and-security-acceptance-required-before-activation-memberships-are-enabled) remains authoritative. This report uses passing evidence from different focused runs at the boundary each run exercises.

| ID | Passed in isolated development | External or production evidence still open |
|---|---|---|
| V01 | 43.7a/c local password/TOTP operator authentication, distinct authorized decisions, fresh review, exact enrollment/activation binding, one-use delivery and provider failure. A05–A06 preserve original and legacy binding. | Approved external platform IdP, live sponsor/applicant proofing, legacy attestations and independent recipient channel assurance. |
| V02 | 43.7a/c canonical digest, staged TLS POST, Origin/CSRF, cookie scope and rotation, expiry, local handoff loss and no replay. A11 supplies actual commit/response-loss reconciliation evidence. | Approved deployment TLS, browser/client and delivery integration and operational handoff monitoring. |
| V03 | 43.7b real Argon2id target and worst accepted profile, dummy/wrong-password samples, PHC bounds, admission and no open DB transaction during concurrent KDF. | Production hardware calibration, password policy, resource sizing and timing-leakage assessment (O10). |
| V04 | 43.7b shared source/tenant/global limits and worker slots, durable database counters and restart, cold start and outage denial. A06–A07/A10 cover per-subject budgets and stale results. | Trusted deployed attribution, multi-instance ingress/limiter, availability and recovery runbook (O10). |
| V05 | 43.7a–c policy-scoped local wrapping, canonical authenticated envelope and binding, custody outage denial, one-time MFA-rendered QR and terminal cleanup. | External KMS/HSM workload IAM, key lifecycle, erasure and restore assurance (O05/O06). |
| V06 | 43.7b real counter-window, ambiguity, drift/rollback and lock-wait cutoff tests. 43.7c confirms actual code through the protected workflow and denies replay. | Trusted deployed time source, approved clock/OTP policy and authenticator interoperability (O02). |
| V07 | A04/A13 and 43.7b/c independent database principals, limited IPC, grant/control separation, MFA-only custody, cross-service denial, local provider faults and diagnostic/audit canary scan. | Real OS/network workload controls, approved secret distribution, production log/telemetry redaction and retention. |
| V08 | 43.7c independently approved 0008 enrollment to one confirmed activation over protected HTTPS, no session/JWT/access grant, plus hold/expiry, restart, provider and audit fault handling. A05/A07–A12 supply unchanged per-stage denial, role/credential drift, real concurrency, stale claims and uncertain-commit coverage. | End-to-end validation with approved providers and production operational settings. Separate later login/session, recovery and physical access gates remain in force. |

**Recommendation:** Ready for management approval of Step 43 development completion on the isolated evidence. Step 43 remains pending that approval. External assurance and production readiness stay open and activation memberships remain disabled outside the disposable test setup.

### Actual application and security acceptance (required before activation memberships are enabled)

| ID | Scenario | Required result |
|---|---|---|
| V01 | Real identity and platform approval | Test with isolated IdP/identity evidence fixtures and independently authorized distinct operator subjects, fresh platform MFA, verified sponsor/appointment, applicant evidence and independent delivery. Wrong operator privilege, stale MFA, same individual/self-approval, unverified contact, raw token replay, invalid legacy evidence and wrong tenant/request/credential must fail. Verify platform does not store raw evidence, secrets or password verifier in application DB/audit. |
| V02 | Domain-bound tokens | Verify 32-byte CSPRNG challenge and handle, canonical domain/tenant/flow SHA-256 digest test vectors, wrong type/flow/org/digest, secure cookie and CSRF/origin/expiry, new handle after redeem/password success, stale handle rejected, no tokens in URLs/logs/diagnostics. Test delivery lost or result lost → reconcile and close/reissue with fresh proof, never redisplay. |
| V03 | Argon2id library and resource policy | Generate and verify real unique-salt PHCs under approved input profile; wrong password, malformed/noncanonical/weak/excessive envelope or request, no dual normalization attempts, documented legacy encoding. Use actual dummy hash for admitted unavailable users, compare generic responses/timing. Benchmark current upper bounds and target costs across workers, enforce bounded KDF CPU/RAM/queue and no DB transaction held during KDF. |
| V04 | Admission and durable failure policy | Check trusted ingress source/network identification, shared source/tenant/global admission before DB/KDF, unknown locator attempts create no rows, per-flow/subject counts/issuance across reissue, lock escalation deadline, no extension when locked, verified-only failure counter reset, safe saturation. Restart workers/DB, stale claims reject, durable counters persist, outage denies, conservative ingress restart recovery. |
| V05 | Encrypted TOTP | Use real vetted library and KMS/HSM test fixture, canonical v1 binary envelope/AAD vectors, 20-byte unique seed, random UUID/DEK/nonce, valid wrap/unwrap, wrong key/tag/length/version and tenant/user/factor ciphertext swapping, provider denied/outage. QR locally generated once after commit, no third-party/redisplay, abandoned setup revokes pending factor under closed flow. MFA verifier alone can decrypt; no PHC/proof authority crossover. |
| V06 | Real TOTP proof, time and races | RFC 6238 vectors and proposed six-digit parameters, current/prior acceptable, future/older/ambiguous/incorrect rejection, clock drift and rollback, timestamp window expiration while waiting for tenant lock, replay after confirmation, real concurrent verification of a counter; only one committed activation. Verify claims bind actual MFA-decrypted factor and envelope fingerprint. No user-supplied bool/counter accepted as trusted proof. |
| V07 | Workload privilege isolation and logging | Separate authenticated platform/password/MFA worker identities and DB pools, KMS permissions and protected transport. Prove each cannot write another authority's proof, arbitrary SQL, bypass canceled flow or acquire peer/definer creds. Scan HTTP, SQL, worker errors, telemetry, audit and test evidence for secrets, redaction and absence of PII. Fail closed on audit/KMS/IdP/DB/limiter failure; no credentials or raw authentication data committed. |
| V08 | End-to-end initial activation | From independently verified 0008 enrollment through new activation challenge, real password and TOTP, exactly original fresh tenant becomes active once with confirmed factor and durable proof. Cancel/hold/expire at every stage, stale verifier result, uncertain commit and restart, preactivation replacement or role change all fail safely. No dashboard access/session/JWT/refresh or direct gate admission created by activation. |

The isolated test profile uses provisional constants from the specification. Reconcile approved limits and parameters before production. Full recovery, session/refresh/step-up, general login/directory, protected credential replacement, runtime access checks and independent emergency egress remain later acceptance work. Production activation stays disabled.

## Step 44.1 administrator login smoke check

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 10 -AdministratorLoginOnly -ActivationPython (Get-Command python).Source
```

Passed on 2026-12-22 with disposable PostgreSQL 17.12, generated local credentials and loopback HTTPS. The harness applies the 0009 baseline, bootstraps the new NOLOGIN roles, applies 0010 and compares the previous history. A second 0010 run leaves the full history unchanged.

- Created and activated synthetic administrators using the existing Step 43 path through the new migration prefix. Activation alone created no sessions.
- Checked cross-role ACLs, denied actual MFA lookup of an attempt with no protected password proof, and rejected a forged proof operation on the browser channel.
- Ran the separate login-password, MFA, session and HTTPS processes. A wrong password was denied. Real Argon2id and a later TOTP produced an MFA-marked session. The JWT-backed probe passed, while a modified signature and mismatched tenant were denied.
- Confirmed refresh rotation, rejection of the spent digest and invalidation of its replacement family. Verified logout and the transactional revocation of an active session after a capability change.

The first runs exposed dependent-grant order, scalar JSON adaptations and 0009 credential guard/check integration issues. These were corrected before the passing run. The test server and generated credentials were removed. The existing FaceAccess database was untouched.

## Step 44.2 consolidated administrator login acceptance

**Passed on 2026-12-22** using Python 3.11 and a disposable PostgreSQL 17.12 instance, loopback HTTPS, separate authenticated login workers and a local custody provider. The isolated development result is submitted for management approval. Step 44 remains open.

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 11 -AdministratorLoginOnly -AdministratorAcceptance -ActivationPython (Get-Command python).Source
```

| Approved acceptance group | Observed result |
|---|---|
| Login, tenant and authority | **Passed.** Ten genuinely activated synthetic administrators and one pending TOTP enrollment were created through Step 43. Activation created zero sessions. Unknown tenant/user, inactive or pending-factor account, wrong password/OTP, cross-tenant proof and refresh, and unauthorized routine/table access were denied. Separate worker PIDs, private peer authorization, shared admission exhaustion and all 23 application tables with forced RLS were verified. |
| Proof binding, expiry and replay | **Passed.** Wrong attempt, user, role, password/factor IDs and tenant denied. Missing, reused and expired proof and a stale account snapshot denied. The private proof slot rejected substitution and expiry. Actual durable 30-second proof expiry was observed while other checks ran. Current valid counter accepted once, old/future/negative/previously used counters and a repeated HTTP OTP denied. Parallel authenticated transactions waited on the tenant advisory lock; one claim and one session finalization succeeded. |
| JWT and live session | **Passed.** Real HTTPS issuance and live probe. Wrong signature/key, algorithm, type, issuer, audience, issue time, expiration, lifetime, tenant, user and session claims denied. Idle, absolute and MFA deadlines were exercised by aging timestamps in the disposable fixture. The earlier 44.1 HTTPS logout and normal rotation evidence was reused. |
| Concurrent refresh and lifecycle | **Passed.** Two separate authenticated refresh connections blocked on the tenant lock and one rotation committed; replay revoked the entire session and both token rows. Retrying a consumed digest after a deliberately discarded committed response revoked access. Malformed refresh was denied and malformed logout cleared the cookie. Account suspension, password/factor revocation, role reassignment and capability removal committed while a probe waited, then denied its live authorization and refresh. Logout also revoked the directly tested session. |
| Transaction and service faults | **Passed.** Explicit rollback after successful finalization left counter, session, token and success receipt unchanged. Injected login-success and refresh audit failures rolled back associated state; a fresh login could complete afterward. Injected signer failure returned generic denial and revoked the undisclosed session. The disposable database was stopped and restarted while workers stayed alive; protected use failed closed during outage and revoked access remained denied afterward. Terminating local custody prevented login with unchanged counter/session/token/receipt state. |
| Redaction and compatibility | **Passed.** Synthetic password, PHC, TOTP seeds, name, raw refresh and JWT canaries were absent from audit metadata, disposable database logs and captured worker diagnostics. Failed browser login responses contained generic denial and no cookie. Loopback TLS uses the existing protected browser middleware. Migration application and reruns preserved earlier history, and real activation and pending enrollment continued to work through 0011. Prior Step 43 A01–A13/V01–V08 and 44.1 evidence was reused for unchanged boundaries. |

Two earlier acceptance attempts identified a test-fixture tenant mismatch during the outage probe and a real credential expiration defect. The latter was reproduced by observing a blocked non-superuser login transaction cross the password expiry boundary. Migration 0011 uses a current snapshot and clock in the eligibility helper after the lock, and the final run denied both password and TOTP expiration during an observed wait. The existing 0010 migration remains unchanged. The login session worker also treats malformed cookie values as unrecognizable tokens, allowing generic refresh denial and cookie-clearing logout. All final consolidated groups passed after these corrections.

The temporary clusters were stopped and their data and generated credentials removed. The existing database was untouched. The acceptance suite exercised the current read-only protected endpoint and concurrent lifecycle changes. Future privileged mutation endpoints need their own in-transaction authorization tests. The rate-limit fixture advances the coordinator's clock between independent cases, and all cryptography, database transactions, HTTP requests and service failures run against local isolated services. External provider assurance, production signing custody and key rotation, deployed workload/ingress isolation, operational time and rate settings, recovery, audit and retention approval, and release authorization remain pending under the decision register.

## Step 45.1 tenant role administration smoke check

**Passed on 2026-12-22** with Python 3.11.9, isolated PostgreSQL 17.12, loopback HTTPS, separate authenticated service logins/pools, local custody and synthetic credentials. Run the focused implementation check:

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 12 -AdministratorLoginOnly -RoleAdministrationOnly -ActivationPython (Get-Command python).Source
```

- Applied bootstrap 08 and migrated through 0012; rerun recorded no pending migration and preserved earlier history. Verified all 23 application tables with forced RLS. Real Step 43 activation produced no session and Step 44 HTTPS login, protected probe and logout succeeded with the new administration worker running separately.
- Listed the exact tenant roles in bounded pages and looked up a synthetic subordinate. Created, edited and deleted a custom role, including a Unicode name, and assigned/reassigned an existing subordinate to a custom and lower seeded role. Denied foreign tenant/user/role IDs, reserved/duplicate capability codes, protected role name variants, system-role edits, self-assignment, Administrator promotion, stale expected fields and referenced role deletion.
- Used actual non-superuser role administration and login-session principals to deny credential read, direct role mutation, context/internal helper access, owner escalation and cross-service role API access. A genuine session aged past five minutes could read roles and could not mutate. After logout it could not list roles.
- Both legacy PASSWORD and synthetic PASSWORD_TOTP families for an affected subordinate were revoked on assignment and capability change. Other users and tenants retained their session families. Injected a mandatory assignment-audit failure (SQLSTATE P0001) and verified that the role change and both session-family invalidations rolled back. Verified success receipt count and actual Administrator actor binding. The existing 0007 seed and original administrator stayed eligible.

Initial runs corrected grant ordering before routine ownership transfer, a reserved SQL variable name, a test query parameter and an intermittent previous-counter activation fixture failure (the fixture now avoids a TOTP window rollover). Final checks passed. The temporary servers were stopped and the generated data/credentials and isolated Python environment removed. No existing database changes. Step 45.2 remains the single consolidated acceptance package for the full [approved matrix](../../docs/DECISIONS.md#delivery-and-development-acceptance), including exact time boundaries, concurrency, broader negative/rollback and redaction checks. No production authorization is established by the focused run.

## Step 45.2 consolidated tenant role administration acceptance

**Passed on 2026-12-22** with disposable PostgreSQL 17.12, Python 3.11.9, loopback HTTPS, independent authenticated database worker identities and local key custody. The full development result is submitted for management approval. Step 45 remains open.

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 12 -AdministratorLoginOnly -RoleAdministrationOnly -RoleAdministrationAcceptance -ActivationPython (Get-Command python).Source
```

| Approved acceptance group | Observed result |
|---|---|
| Valid operations and integrity | **Passed.** Reused 45.1 protected HTTPS CRUD/assignment evidence and exercised empty capability sets, create/edit/delete and lower seeded assignments through authenticated routines. Invalid/overlong/duplicate or protected names, malformed/unknown/reserved capabilities, stale expected values, cross-tenant IDs and inactive role references were denied. The application retains all 23 forced-RLS tables and the prior private activation relation. Prefix application/reruns through 0012 preserved recorded history. |
| Hierarchy and last administrator | **Passed.** All four seeded role definitions resisted mutation/deletion. Self-assignment, active and inactive protected peers, Administrator promotion, a subordinate's synthetic MFA session, missing management capabilities, delegation of a recognized capability absent from current actor authority, and changes to currently superior roles were denied. The original administrator's session stayed invalid following suspension/reactivation; the expired original PASSWORD credential denied mutation during an observed tenant lock wait. Protected provisioning/recovery and broader operator authentication remain separate scopes. |
| Tenant and service boundaries | **Passed.** Three exact API signatures had the intended service ACL and no PUBLIC execution. Eight unrelated service logins lacked the new API grants. Restricted non-superuser calls denied direct secret/table/role/session access and mismatched tenant/user/session binding. Owner attributes and secret projections were checked. A rollback-only assumption of the non-login owner verified positive same-tenant reads, foreign read/update isolation and foreign insert denial. Reused one authenticated connection across tenants; malformed transaction context was safely initialized and a fabricated valid transaction context was rejected. HTTPS denied foreign tokens, extra actor fields and missing origin/CSRF protection. Prior 45.1 worker/proof/private helper evidence carries forward. |
| Live MFA and concurrency | **Passed.** Verified successful mutation just before the five-minute cutoff, denial after waiting across it, continued eligible read access, unchanged MFA time after actual refresh, and future-MFA denial. Aged disposable session timestamps for exact idle, absolute and general-MFA boundary crossings; a signed short-lived JWT expired while the actual HTTPS worker waited. Measured real advisory lock waits in separate authenticated transactions for competing expected-state role edits, edit versus assignment, target permission changes, refresh versus actor revocation, suspension and credential expiry. All resulting transitions followed current state. |
| Atomicity, audit and redaction | **Passed.** Both PASSWORD and PASSWORD_TOTP families for multiple members were revoked, including retained consumed predecessor rows; unaffected users remained live. A real rotated administrator family was revoked during capability removal. Prior 45.1 audit-fault rollback evidence was reused. Explicit rollback, injected late legacy refresh revocation failure after MFA-family invalidation, and real lock timeout preserved role, families and receipt state; a subsequent authorized retry committed. An intentionally discarded committed result could be reconciled by current state and its correlation could not create another success. Exact actor/target/correlation and creation/assignment audit metadata matched the committed changes, denials omitted unknown targets, malformed and duplicate reserved receipts were rejected, and rollback-only positive control grants demonstrated protected audit update/delete and generic writer forgery denial. Actual DB stop/restart returned generic 503 for a mutation with no partial write and restored eligible reads. Synthetic password/PHC, TOTP seeds, role name/description canary, JWT and refresh canaries were absent from audit metadata, DB logs and captured worker diagnostics; denied HTTPS responses contained generic denial and no credentials. |
| Step 43–44 compatibility | **Passed.** Two genuine initial administrator activations through 0012 created zero sessions. Actual HTTPS password/TOTP logins, protected probe, refresh rotation and spent-token replay denials passed in the new gateway. Prior 44.2 proof, signer/custody, JWT and refresh evidence and 45.1 normal logout evidence are retained. |

The final suite passed after expanding the assertions for owner-level RLS, exact metadata, observed deadline crossings and consumed refresh retention. No application defect was found and no migration, bootstrap or backend change was required. The consolidated package uses the existing disposable harness, smoke fixtures, rollback helpers and local worker transport. The shared admission fixture advances its own monotonic clock between independent HTTP cases; database and signed expiry boundaries use actual clocks. Synthetic sessions for subordinate users and original administrators with altered eligibility are test-only fixtures, since general user/administrator lifecycle and protected recovery operations are outside the current implementation. The actual authentication and refresh cases use genuine activated subjects and verified credentials. Rollback-only owner probes and the temporary fault triggers do not add lasting database grants. The isolated clusters were stopped and temporary data and credentials removed. The existing FaceAccess database was untouched.

The accepted isolated evidence supports development completion approval. The authenticated worker is a trusted gateway delegate; deployed workload/credential/network isolation, external provider assurance, signing and KMS custody/rotation, production delegation and MFA/step-up policy, recovery, trusted time, operational rate/session settings, audit retention and restore/revocation policy remain pending. See [DECISIONS.md](../../docs/DECISIONS.md#step-45-implementation-design).

## Step 46.1 tenant user management smoke check

**Passed on 2026-12-22** using PostgreSQL 17.12 and Python 3.11.9 on a disposable loopback cluster. The harness bootstraps the non-login roles, checks migration history as it applies 0001–0013 and verifies a safe rerun.

```powershell
python -m pip install -r backend/requirements-activation.txt fastapi==0.168.4 uvicorn==0.58.0
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 13 -AdministratorLoginOnly -RoleAdministrationOnly -UserManagementOnly -ActivationPython (Get-Command python).Source
```

- Exercised real Step 43 activation, Step 44 proof/session routines and Step 45 assignment through authenticated database principals. Verified all 23 application tables with forced RLS. Denied direct profile ciphertext and verifier/embedding reads, hard user deletion, cross-service routine execution, foreign/protected roles and targets, and suspension of the original Administrator.
- Created and found subordinate users through bounded literal search, denied duplicate normalized usernames and stale versions, and verified name-only corrections preserve sessions while username changes revoke the affected family. Exact encrypted contact read/write accepted a synthetic AEAD envelope, rejected empty ciphertext, reset only the affected verification and preference revision, and cancelled the affected processing job. Unaffected channel and finalized delivery state were preserved.
- Role assignment cancelled only the pending manual OPEN. Suspension revoked both session methods and cancelled pending entries/jobs while retaining credentials, consent and history and suspending direct grants/terms. Reactivation preserved the suspended grant state and cancelled work. Soft delete denied reactivation and username reuse, cleared encrypted contacts, revoked credentials and own entitlements, withdrew consent, deleted the synthetic template, cleared a pending command's face proof and cancelled pending entries/jobs. Shared grants, unrelated profiles, access history, acknowledged work, CLOSE and STOP states were verified.
- An injected mandatory deletion-audit failure reached the late receipt insert and rolled back user, template, session, command and notification changes. The next authorized attempt committed with a protected deletion receipt bound to the actual actor. Initial runs corrected ownership-scoped session-helper EXECUTE and the existing structural credential constraint validator grant. Final run passed. Temporary clusters and generated credentials were removed, and the existing database was untouched.

These focused checks remain evidence for channel-specific consent changes and cancellation, late soft-delete audit rollback, username reservation and preservation of finalized commands. The consolidated package below covers the remaining [46.2 acceptance matrix](../../docs/DECISIONS.md#delivery-and-development-acceptance-1).

## Step 46.2 consolidated tenant user-management acceptance

**Passed on 2026-12-22** with PostgreSQL 17.12 and Python 3.11.9. The final run exited successfully and the harness removed the disposable cluster and credentials. No application defect required changes to migration 0013 or earlier migrations.

Run from the repository root with the existing isolated activation test dependencies. The harness initializes PostgreSQL 17.12 on a fresh loopback port with disposable credentials, applies and reruns migration prefixes through 0013, and shuts down and removes the cluster after the run.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 13 -AdministratorLoginOnly -RoleAdministrationOnly -UserManagementOnly -UserManagementAcceptance -ActivationPython (Get-Command python).Source
```

| Acceptance area | Consolidated verification |
|---|---|
| Roster and role scope | Real authenticated service calls create subordinate users, reject malformed input and protected identities, and return minimal projections. A 51-result literal prefix test verifies 50+1 pagination, stable cursor order and tenant isolation. Existing 46.1 evidence covers normalization, reserved usernames and profile/state operations. |
| Authentication and tenant context | Exactly seven reviewed API grants. Non-login owner and service roles lack elevation and bypass privileges. Direct service reads, verification updates, cross-service calls and helpers are denied. Missing, malformed, overflowing, stale and fabricated context deny or fail closed. A reused connection checks cross-tenant bindings. Real lock waits cross the five- and fifteen-minute MFA, JWT, idle, absolute and credential deadlines. Capability removal revokes the session family. |
| Contact privacy | Local ciphertext fixtures exercise malformed and oversized envelopes, unsupported channels, AAD tenant/user/channel separation, exact read auditing, correlation replay, stale writes, null removal and verification denial. Existing 46.1 evidence covers matching-channel preference and claim invalidation while preserving the other channel. |
| Lifecycle and history | Independent authenticated connections compete on profile, role assignment, suspension and deletion versus reactivation. Both session methods revoke current and consumed refresh descendants without removing history. Tests inspect post-lock authority, suspended and revoked grants/terms, closed consent, removed templates, cancelled claims and OPEN state. Finalized notification history, access and egress events, shared grants and CLOSE/STOP remain intact. |
| Atomicity and compatibility | Explicit rollback, injected audit failure and real lock timeout leave the profile, families and receipt unchanged. Protected receipt validation and no duplicate success, forgery, rewrite or deletion are checked against positive controls. Synthetic secret and personal-data canaries are checked in audit rows and PostgreSQL logs. Two real Step 43 activations and Step 44 database logins plus a Step 45 assignment exercise compatibility. Verify 23 forced-RLS tables and prior migration histories and reuse earlier regression evidence. |

The database fixture verifies safety-related records and post-lock eligibility. Physical device dispatch, live provider delivery and verification, contact key custody, production retention and erasure, and user-management backend routes have separate acceptance requirements.

## Step 47.1 tenant user management HTTPS smoke check

**Passed on 2026-12-22** with PostgreSQL 17.12 and Python 3.11.9 on a disposable loopback cluster. Run with the isolated activation dependencies and the existing FastAPI HTTPS fixture.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 13 -AdministratorLoginOnly -RoleAdministrationOnly -UserManagementOnly -UserManagementApiSmoke -ActivationPython (Get-Command python).Source
```

- The real administrator activated, logged in, assigned a role through the existing role worker and logged out. The user API exercised creation, exact lookup, literal search, profile changes, suspension, reactivation and terminal soft deletion. The full-width Unicode test paginated 51 rows over the bounded IPC channel.
- Authenticated database identities denied direct contact reads, escalation to the routine owner and cross-service calls. HTTPS checked protected roles, cross-tenant access, strict input rejection, stale revisions, admission denial, expired sensitive MFA and revoked sessions.
- A separate contact key process sealed a synthetic email destination under the expected tenant/user/channel AAD. The fixture independently verified the stored ciphertext, checked flag-only readback and explicit removal, and checked protected audit records and PostgreSQL logs for synthetic sensitive canaries.
- Migration prefixes through 0013 applied and reran with unchanged recorded history. The harness stopped and removed the cluster and disposable credentials.

The consolidated run below reuses the HTTPS fixture and the earlier database evidence.

## Step 47.2 consolidated tenant user management API acceptance

**Passed on 2026-12-22** using Python 3.11.9 and disposable PostgreSQL 17.12. The harness applied and safely reran migration prefixes through 0013, then stopped and removed the isolated cluster and its credentials. No application or database defect required an implementation change.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 13 -AdministratorLoginOnly -RoleAdministrationOnly -UserManagementOnly -UserManagementApiAcceptance -ActivationPython (Get-Command python).Source
```

| Acceptance area | Evidence |
|---|---|
| HTTPS operations and validation | Exercised all user routes and existing role assignment. Checked origin and CSRF headers, no-store and generic errors, malformed and oversized bodies, strict field and ID types, protected identities, literal search and stable 50+1 Unicode pagination. |
| Tenant scope, privileges and live authorization | Genuine Step 43 activation and Step 44 login, valid and expired bearer tokens and logout. Wrong tenant and foreign targets denied. Authenticated service logins failed direct secret reads, owner escalation and cross-service routine calls. Requests crossed the five- and fifteen-minute MFA cutoffs during observed advisory lock waits. |
| Concurrent changes | A role assignment on an independent authenticated connection held the tenant lock while an HTTPS profile update queued. The assigned role survived and the stale profile update was denied. Successful profile changes, suspension, reactivation and terminal soft deletion were verified alongside the prior Step 46 concurrency and historical evidence. |
| Contact confidentiality and isolation | Verified stored AES-256-GCM ciphertext independently for email and WhatsApp with their own AAD. Checked flag-only reads, explicit removal, channel-specific verification and claim cancellation, and failure when the dedicated key process stopped. |
| Faults, audit and redaction | A mandatory audit fault rolled back deletion, family revocation and dependent cleanup. The safe retry produced one protected success receipt. During an actual database stop the write returned 503 and left no success receipt or mutation after restart. A closed user-service channel failed safely while the session worker remained available. Responses, audit records and PostgreSQL logs were checked for redacted errors and synthetic sensitive canaries. |

Management completion approval remains pending. This evidence covers isolated development. Live contact verification and delivery, production key custody, deployment supervision and the existing release gates retain separate acceptance.

## Step 48.1 tenant facilities HTTPS smoke check

**Passed on 2026-12-22** with PostgreSQL 17.12 and Python 3.11.9 on a disposable loopback cluster. The harness applied and reran migrations through 0014, checked previous history and removed the cluster and credentials. The focused Step 47.1 HTTPS regression also passed on a separate disposable cluster.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 14 -AdministratorLoginOnly -RoleAdministrationOnly -FacilityManagementOnly -ActivationPython (Get-Command python).Source
```

- Verified all three facility resources over the protected HTTPS app, including create, literal search, parent filtering, lookup, edit and deactivation. Cross-tenant parents and reads, stale revisions, caller-supplied parent/type changes and stale write MFA were denied.
- Checked actual authenticated worker boundaries and all 23 forced-RLS application tables. IANA names were validated independently by the API and SQL. A suspended non-revoked daily schedule blocked a zone interpretation change. After resolving the fixture dependency, the allowed time-zone update cancelled pending entry while retaining the prior access-log time zone.
- Deactivating an ancestor left descendants locally active but effectively inactive and ineligible for entry. Verified pending central OPEN cancellation, retained CLOSE/STOP and acknowledged work, preserved emergency-egress history and the protected deactivation receipt. An injected late audit failure rolled back both facility state and command cancellation.
- The first run identified the existing audit constraint's validator privilege requirement. The corrected migration grants only that validator to the facilities routine owner. The Step 47.1 regression fixture's foreign-tenant reference was also corrected. No previous migration file changed.

The consolidated package below reuses this facility workflow and the existing administrator fixtures.

## Step 48.2 consolidated tenant facilities API acceptance

**Passed on 2026-12-22** with PostgreSQL 17.12 and Python 3.11.9. The harness verified prior migration history and safe reruns through 0014, then stopped and removed the disposable cluster and credentials. The forbidden hardware-status request fixture was corrected before the final run. Application code, migration files and database grants were unchanged.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 14 -AdministratorLoginOnly -RoleAdministrationOnly -FacilityManagementOnly -FacilityManagementAcceptance -ActivationPython (Get-Command python).Source
```

| Acceptance area | Isolated evidence |
|---|---|
| HTTPS and isolation | All 15 endpoints, strict malformed input, origin and request limits, literal prefixes, and 50+1 pagination for each resource. Real service identities could execute only the reviewed facility routines and had no general table privileges. Verified foreign parent and mismatched tenant/session denial and clean transaction-local context on a reused connection. |
| Live authorization and concurrency | Separate authenticated transactions demonstrated stale-edit rejection and prevention of child creation when the parent retired during an observed lock wait. Verified five- and fifteen-minute MFA expiry and JWT expiry while waiting, then capability removal and durable session revocation. |
| Schedules and safety | Invalid IANA inputs were rejected. Suspended and future overnight daily schedules prevented reinterpretation. Expired daily and current all-day grants allowed an otherwise valid edit. Confirmed inherited entry denial, cancellation of affected pending OPEN, and preservation of sibling commands, CLOSE/STOP, acknowledged commands, emergency-egress events, and historical time-zone snapshots. |
| Faults, audit and compatibility | Explicit and injected audit rollback preserved facility and queue state. Verified typed audit validation, one successful receipt per correlation, redacted errors and logs, real database outage and recovery, and closed facilities worker channel. Reused the existing activation and administrator fixtures, live login/logout, role and user APIs, and verified 23 forced-RLS tables. |

Management completion approval is pending. These checks cover database eligibility, queue state and history. Physical dispatch and independent egress under deployed conditions require hardware acceptance.

## Step 49.1 access plans and subscriptions HTTPS smoke check

**Passed on 2026-12-23** using Python 3.11.9 and PostgreSQL 17.12 on a disposable loopback cluster. The harness verified safe reruns through 0015, all prior migration history and 23 forced-RLS application tables. It stopped and removed the cluster and generated credentials.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 15 -AdministratorLoginOnly -RoleAdministrationOnly -SubscriptionManagementOnly -ActivationPython (Get-Command python).Source
```

- Exercised plan creation, exact lookup, literal search, edit and retirement over protected HTTPS. Rejected invalid money and currency inputs, including an invalid-scale value through the authenticated SQL routine, and verified exact decimal round-trip.
- Verified fixed and indefinite assignment, finite successor boundaries, current/scheduled/expired projection without status rewrites, suspension and revocation. Overlapping active and suspended terms were denied. Revoked ranges were retained as history and no longer blocked replacement. Plan edits preserved existing term dates and retirement preserved references.
- An injected late renewal audit failure rolled back both closure of an open predecessor and insertion of its successor. A safe retry produced one success receipt bound to predecessor and successor.
- Checked authenticated cross-service and direct table denials, foreign plan denial, current session and write MFA freshness, and exercised existing login, role, user and facility endpoints. The first run's audit validator function mismatch was corrected in the new migration and the focused suite reran successfully.

The consolidated package below reuses the focused plan and subscription workflow and the existing administrator fixtures.

## Step 49.2 consolidated access plans and subscriptions API acceptance

**Passed on 2026-12-23** with Python 3.11.9 and PostgreSQL 17.12 on a disposable loopback cluster. The harness verified 23 forced-RLS application tables and unchanged prior migration history on reruns through 0015. It stopped and removed the cluster and generated credentials. The RLS probe and the comparison of SQL and HTTPS timestamp representations were corrected before the final run. Application code, grants and migration files were unchanged.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 15 -AdministratorLoginOnly -RoleAdministrationOnly -SubscriptionManagementOnly -SubscriptionManagementAcceptance -ActivationPython (Get-Command python).Source
```

| Acceptance area | Isolated evidence |
|---|---|
| API, pricing and tenant isolation | Exercised all 11 HTTPS endpoints, strict validation, bounded plan and term pagination, literal search, exact decimal bounds and currency format. Verified foreign records, mismatched sessions, narrow routine grants, isolated context on a reused connection and the user-lock policy's write denial. |
| Validity and live authority | Verified the instant at each half-open validity boundary and its adjacent microsecond with the same database evaluator. Observed actual HTTPS transitions from scheduled to current to expired without a stored status rewrite, plus renewal after expiry. Observed five- and fifteen-minute MFA expiry and JWT expiry during real advisory-lock waits. Capability removal revoked the original session. An isolated session fixture then showed plan authority remained distinct from subscription authority. |
| Renewal, overlap and history | Separate authenticated database transactions held the tenant lock while HTTPS assignment and renewal queued. Losers were denied and the resulting term boundaries and history were preserved. Reused the finite renewal, indefinite closure, active and suspended overlap, and late renewal-audit rollback checks. Confirmed a suspended future dependency blocked retirement until revoked. |
| Faults, audit and compatibility | Explicit retirement rollback, injected mandatory renewal-audit failure, unique successful correlation and generic replay denial. Verified no partial mutation or success receipt after a controlled database stop/restart, safe retry, and a redacted worker-channel failure while the facilities worker remained available. Checked audit and PostgreSQL logs for synthetic canaries and exercised the existing activation, login, role, user and facilities paths. |

Step 49 management completion approval is pending. O07 production semantics and release gates remain open. Permission schedules, device enrollment, entry authorization and physical gate control remain separate.

## Step 50.1 access permissions and schedules HTTPS smoke check

**Passed on 2026-12-23** on a disposable PostgreSQL 17.12 cluster with Python 3.11.9. The harness verified prior migration history and safely reran through 0016, checked all 23 forced-RLS application tables, then stopped and removed the cluster and generated credentials.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 16 -AdministratorLoginOnly -RoleAdministrationOnly -PermissionManagementOnly -ActivationPython (Get-Command python).Source
```

- Exercised all six protected HTTPS routes and existing role, user, facility, plan and subscription endpoints. Verified foreign-zone denial, subject exclusivity, worker privilege denial, malformed schedules and stale write MFA.
- Checked direct and plan grants, missing and valid subscriptions, additive eligibility, default denial, permanent and temporary periods, and read-time expiry. Evaluated exact half-open validity and same-day/overnight boundaries, repeated fall-back instants and a skipped spring-forward window through the internal permission evaluator.
- Verified direct and plan-scope cancellation of affected unacknowledged automatic OPEN commands while preserving manual OPEN, CLOSE/STOP, acknowledged work, an unrelated command, historical access and an emergency-egress event. An injected late audit failure rolled back both grant and queue changes. The successful retry recorded a protected receipt.

The consolidated package below reuses the focused permission workflow, schedule checks and existing administrator fixtures.

## Step 50.2 consolidated access permissions and schedules API acceptance

**Passed on 2026-12-23** on disposable PostgreSQL 17.12 with Python 3.11.9. The harness verified 23 forced-RLS application tables and safe reruns with prior migration history preserved through 0016. The invalid-status test fixture was corrected before the successful run. The harness stopped and removed the cluster and generated credentials.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 16 -AdministratorLoginOnly -RoleAdministrationOnly -PermissionManagementOnly -PermissionManagementAcceptance -ActivationPython (Get-Command python).Source
```

| Acceptance area | Verified isolated behavior |
|---|---|
| HTTPS, validation and tenant isolation | All six API operations, origin and payload checks, malformed timestamps and wall-clock times, exact user-or-plan filters and 50+1 pagination. Verified foreign-row denial, restricted routine grants, direct write denial and clean transaction context after connection reuse. |
| Dependencies, schedules and live authority | Direct and plan grants, active subject, plan and facility requirements, absent and suspended terms, exact half-open subscription and permission intervals, runtime expiry without status changes, same-day and overnight windows, repeated fall-back and skipped spring-forward times, and denial for an invalid legacy zone name. Verified five- and fifteen-minute MFA and JWT expiry during observed advisory-lock waits and session revocation after capability removal. |
| Concurrency, cancellation and history | A committed suspension made a queued HTTPS edit stale on an independent authenticated connection. A retained subscription matched a pending automatic OPEN immediately before its term end, while a command at the exact end and a command in a different zone remained pending. The existing fixture also verified direct-grant cancellation, preserved additive eligibility, manual override, CLOSE/STOP, acknowledged work, access history and an emergency-egress event. |
| Rollback, outages and compatibility | Explicit rollback and injected late audit failure restored grant, command and receipt state. A controlled database stop/restart and closed worker channel produced redacted temporary errors. A safe retry committed once and replay was denied. Reused the existing login, role, user, facilities, plan and subscription workflows. |

Step 50 completion awaits management approval. These checks verify administrative and database behavior. Physical dispatch, device enrollment, independent egress and production time-zone policy retain their separate acceptance gates.

## Step 51.1 device lifecycle and enrollment smoke check

Run from the repository root with the existing pinned backend and activation dependencies installed in the isolated Python environment.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 17 -AdministratorLoginOnly -RoleAdministrationOnly -DeviceManagementOnly -ActivationPython $testPython
```

Passed on disposable PostgreSQL 17.12 and Python 3.11.9. The harness applied and safely reran the migration prefix through 0017, then stopped and removed the cluster. The focused fixture exercised all six administrator routes and both device routes over real TLS. It verified required client certificates, exact leaf binding, expired and superseded grants, one-time redemption, stale revisions, inherited facility denial, fresh write MFA, restricted service connections and the 23 forced-RLS application tables.

A separate authenticated transaction staged enrollment while the real mutual TLS request waited on its tenant lock. After rollback the waiting request completed, and a replay failed. Injected audit failures rolled back enrollment and retirement. Retirement revoked the device, retained its historical row and cancelled only the matched pending automatic OPEN in the fixture while preserving CLOSE and STOP. The audit and PostgreSQL log scans found no synthetic secret canaries. This focused result leaves the wider 51.2 matrix, including concurrent successful-commit races and controller-specific manual OPEN cancellation, pending.

## Step 51.2 consolidated device management acceptance

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. Use the 51.1 harness command with `-DeviceManagementAcceptance`. Migration history through 0017 and safe reruns verified. The harness stopped and removed the disposable cluster and credentials. The package includes the shared focused workflow and adds acceptance cases using the same disposable PostgreSQL 17.12 target, synthetic client CA, isolated TLS listeners and authenticated database workers.

| Area | Checks |
|---|---|
| API and database boundaries | All six administrator routes and both mutual TLS routes, strict models, point/type/lifecycle filters, 50-row cursor with no duplicates, immutable tenant/point/type, exact service grants, foreign-tenant denial and forced RLS on all 23 application tables. |
| Credentials and authorization | Required client cert and proof of possession, untrusted and expired chains, wrong purpose, malformed and ambiguous identities, fingerprint substitution, live capability and revocation checks, write MFA freshness, and grant expiry during an observed advisory-lock wait. |
| Races and safety | A committed enrollment defeats the waiting replay and a stale retirement. A committed retirement defeats a waiting enrollment. Verify exactly one durable enrollment receipt, denial on the same TLS connection after retirement, originating-device and destination controller cancellation, and retained safety, acknowledged commands and egress history. |
| Failure recovery | Injected audit failures, isolated database stop/restart, separately closed device worker channels, protected receipts and redaction. Run current administrator session, role, user, facility, plan and permission routes alongside the device feature, reusing earlier consolidated evidence. |

Production CA and credential operations, hardware testing, live entry, actuation and independent emergency egress remain separate release requirements.

## Step 52.1 biometric consent and template smoke check

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 18 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricManagementOnly -ActivationPython $testPython
```

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. The harness applied and safely reran the migration prefix through 0018, then stopped and removed the disposable cluster. It uses protected HTTPS and separate local provider, custody and worker channels. Test identities and embeddings are synthetic. The package exercises the seven routes, proof binding and replay, expiry and renewal, authenticated metadata binding, withdrawal and audit rollback, the observed enrollment wait on the tenant lock, scoped OPEN cancellation and the existing account deletion path. Consolidated 52.2 acceptance and production requirements remain separate.

## Step 52.2 consolidated biometric consent and template acceptance

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. Add `-BiometricManagementAcceptance` to the 52.1 command. This package runs the shared focused fixture with isolated synthetic subject authentication, dedicated worker and custody channels, and protected HTTPS. Migration history through 0018 and safe reruns passed. The harness stopped and removed the disposable cluster and its generated credentials.

| Area | Verified |
|---|---|
| HTTPS and authorization | All seven endpoints, strict models, stable 50-item cursors, isolated subject sessions, explicit policy confirmation, wrong proof and session denial, exact restricted service routine grants, foreign tenant denial and 23 forced-RLS application tables. |
| Boundary and storage | Policy bytes and term persisted as accepted. Consent and template state at expiry-minus-one-microsecond and at expiry. Proof, consent and five-/15-minute MFA deadlines crossed during observed lock waits. Independent AES-256-GCM decryption verified 128 synthetic values and rejected altered associated fields. Metadata excluded ciphertext, key references and proof details. |
| Concurrent transactions and preservation | Both committed enrollment/withdrawal and enrollment/deletion orderings across the package. Exact template and consent cancellation, legacy FACE fallback, preservation of password and manual commands, CLOSE/STOP, acknowledged and completed history, and emergency egress records. |
| Failures and compatibility | Mandatory audit rollback, one successful retry followed by duplicate denial, database restart, custody process loss, subject provider loss with consent worker still available, administrator worker channel loss, live capability revocation during a lock wait and log/audit redaction. Reused earlier evidence and exercised current administrator session, role, user, facility, plan, permission and device routes. |

Production consent assurance, real capture and recognition, liveness, key custody and rotation, retention, and physical entry and egress acceptance remain separate.

## Step 53.1 terminal password smoke check

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 19 -AdministratorLoginOnly -RoleAdministrationOnly -TerminalPasswordOnly -ActivationPython $testPython
```

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. The harness applied and safely reran the migration prefix through 0019, then stopped and removed the cluster. It provisions synthetic subject and terminal credentials only for disposable PostgreSQL and loopback HTTPS/mutual TLS. It exercises the three HTTPS routes, independent confirmation, bounded verification, cooldown, one-use proof, audit rollback and terminal/credential concurrency. A terminal verification committed while subject revocation waited on its tenant lock, then the revocation invalidated the unused proof. The focused run verified no session, gate command or access decision was created. Step 52.1 also passed on a separate disposable cluster after the shared subject-provider change. Consolidated 53.2 and deployment acceptance remain separate.

## Step 53.2 consolidated terminal password acceptance

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. Add `-TerminalPasswordAcceptance` to the 53.1 command. This runs one package with the shared 53.1 fixture, protected HTTPS, real terminal mutual TLS and independent PostgreSQL logins. The harness applied and safely reran the prefix through 0019. It stopped and removed the disposable cluster and generated credentials.

| Area | Observed result |
|---|---|
| Typed routes and authority | All three routes, strict input and redacted response checks, independent subject confirmation, setup evidence expiry and single use, subject/session/operation substitution denial, cross-tenant denial, Argon2id storage, protected administrator credential preservation and exact routine grants. |
| Terminal trust and admission | TLS certificate and type checks, substituted leaf and tenant denial, Visitor role checks, point binding, two-slot shared KDF exhaustion before lookup, concurrent failed results, one-use failure receipts, cooldown and per-device attempt budget. |
| Deadlines and lifecycle | Attempt and proof expiry while waiting on real tenant advisory locks, 30-second proof lifetime and clipping at credential expiry, concurrent one-winner consumption, revocation during verification, and denial of stale proofs after account reactivation. |
| Safety and recovery | Audit rollback and fresh-request recovery, isolated PostgreSQL restart, independent provider and verifier channel failures, redacted errors and audit records, and compatibility checks through Steps 44–52. No dashboard session, access decision or gate command resulted. |

Hardware, production credential recovery and settings, and all live entry and gate requirements remain separate.

## Step 54.1 terminal access decision smoke check

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 20 -AdministratorLoginOnly -RoleAdministrationOnly -AccessDecisionOnly -ActivationPython $testPython
```

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. The harness applied and safely reran the migration prefix through 0020, then stopped and removed the disposable cluster. It uses loopback mutual TLS and synthetic credentials. It covers proof binding and replay, default denial, direct and plan grants, post-lock revocation and expiry, audit rollback, invalid location time zones, unchanged Step 53 proof-only response and worker failure. No gate command or session resulted.

## Step 54.2 consolidated terminal access decision acceptance

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. Add `-AccessDecisionAcceptance` to the 54.1 command. One package reuses the 54.1 fixture and the Step 50 schedule checks. It uses synthetic identities, protected administrator HTTPS and a loopback TLS 1.3 terminal listener. The harness replayed the migration prefix through 0020, compared recorded checksums and removed the disposable cluster and credentials.

| Area | Observed result |
|---|---|
| HTTPS and identity | Rejected malformed, oversized and extra-field requests with generic non-cacheable errors. Rejected missing and substituted TLS credentials, another registered terminal at a different point, a foreign tenant and mismatched attempt or request UUIDs. The original proof remained usable after these rejections. |
| Eligibility and clocks | Direct and subscription-based grants combined additively. An active plan term covered a revoked direct grant and its expiry left a denial. Verified the inclusive start and exclusive end at microsecond precision, same-day, overnight and all-day schedules, both fall-back occurrences, the skipped spring-forward hour and expiry during observed lock waits. Password authorization succeeded with withdrawn biometric consent. |
| Concurrency, persistence and permissions | Two independent authenticated database transactions waited on the tenant lock and produced one proof receipt, one access decision and one decision audit. Permission revocation and account suspension committed first in observed races and changed the outcome. Reactivation required a fresh proof and left suspended permissions ineffective. Verified exact decision-worker execution grants, restricted table and worker access, foreign scope denial, cleared tenant context and all 23 forced-RLS application tables. |
| Rollback, recovery and compatibility | Injected audit failure rolled back proof consumption and the decision. Verified safe retry after known rollback, database restart and authorization worker replacement. Audit, error responses and database logs were checked for synthetic secret canaries. Exercised administrator authentication, role, user, facility, plan, permission, device and biometric metadata routes and the original Step 53 proof-only contract. No authorization request created a dashboard session or gate command. |

The result supports management review of Step 54 for isolated development. Production device trust, biometric authorization, dispatch revalidation, live gate actuation and independent emergency egress acceptance remain separate.

## Step 55.1 administrator history smoke check

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 21 -AdministratorLoginOnly -RoleAdministrationOnly -HistoryOnly -ActivationPython $testPython
```

**Passed** on PostgreSQL 17.12 and Python 3.11.9. The disposable harness applies and safely reruns the prefix through 0021, runs protected HTTPS with authenticated workers, and removes the cluster and temporary credentials. It checks strict input, foreign tenant denial, both directions of capability independence, stale MFA, 50+1 keyset paging across identical timestamps, exact half-open time bounds, anonymized rows, audit allowlists, scoped worker grants, receipt rollback, fail-closed worker loss, and 23 forced-RLS application tables. No gate commands were created. Consolidated acceptance is reserved for 55.2.

## Step 55.2 consolidated administrator history acceptance

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. Add `-HistoryAcceptance` to the 55.1 command. The package reuses the HTTPS smoke fixture and runs with separate authenticated worker logins. The harness applied and safely reran the prefix through 0021, then stopped and removed the disposable cluster and credentials.

| Area | Observed result |
|---|---|
| Contracts and tenant scope | Both HTTPS routes rejected invalid requests and malformed worker responses. Verified capability independence, foreign tenant denial, foreign cursor substitution as an untrusted local boundary and rejection of a cursor outside the query window. |
| Filters, history and privacy | Both routes paged across 51 equal timestamps, honored half-open time boundaries and exact filters, and excluded internal fields. Verified anonymized subjects and unknown subjects or actors. Existing access and audit rows matched their pre-run snapshots, and no gate command resulted. |
| Live authority and resource bounds | Observed a real tenant advisory lock wait across the five-minute MFA deadline. Verified logout, the 31-day maximum window, the 4 KiB body limit, 50-row responses, admission exhaustion and lock and statement timeouts. Representative forced-RLS seek plans over 10,000 rows per log used the corresponding history indexes and fetched 51 rows under a Limit node. |
| Atomicity, recovery and compatibility | The injected audit failure and timeouts produced no successful read receipt. Verified database restart, history worker replacement, exact service grants, distinct history and management logins and redaction of synthetic canaries. Existing administrator login, logout, role, user and facility routes remained usable. All 23 application tables retained forced RLS and prior migration checksums were preserved. |

Submitted for Step 55 completion approval for isolated development. O14 dispatch revalidation, biometric authorization, retention decisions and other production release gates remain open.

## Step 56.1 access statistics smoke check

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 22 -AdministratorLoginOnly -RoleAdministrationOnly -AccessStatisticsOnly -ActivationPython $testPython
```

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. The harness applied and safely reran the prefix through 0022 and removed the temporary cluster and credentials. Protected HTTPS checks verified IANA local date boundaries across a DST transition, skipped-date zero filling, the 31-day bound, exact filters, anonymized and unknown rows, fixed method order, deterministic top-20 point counts and remainder. Negative checks covered malformed and unauthorized requests, tenant isolation, stale MFA, exact worker grants, rollback after receipt failure and fail-closed worker loss. The Step 55 history route remained usable. All 23 application tables retained forced RLS and the routine created no gate commands. Consolidated checks remain in 56.2.

## Step 56.2 consolidated access statistics acceptance

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. Add `-AccessStatisticsAcceptance` to the 56.1 command. The package reuses the HTTPS smoke fixture and Step 55 deadline and resource checks. The harness applied and safely reran the migration prefix through 0022, stopped the cluster, and removed its directory and credentials.

| Area | Observed result |
|---|---|
| Contracts and aggregates | The protected endpoint rejected malformed input, oversized bodies and malformed worker responses. Verified total, daily and breakdown reconciliation, fixed method order, deterministic point ties and the denied remainder beyond 20 points. |
| Calendar, privacy and tenant scope | Verified exact filters, the 31-day limit, spring-forward boundaries, both fall-back occurrences, a skipped date with adjacent events, and empty buckets. Anonymized and unknown subjects contributed counts. Foreign tenant records and sensitive fields stayed out of results. |
| Concurrency and indexed bounds | A concurrent access insert committed while the report was paused at its audit receipt. The first report kept the original aggregate and the next included the new decision. Representative aggregate scans over 22,000 synthetic rows under forced RLS selected `access_log_tenant_time_idx` without a point filter and `access_log_tenant_point_time_idx` with one. Admission exhaustion and lock and statement timeouts failed closed. |
| Live authority, receipts and recovery | Verified exact MFA expiry during an observed tenant lock wait, capability removal on an existing session, restricted worker and owner privileges, audit failure rollback, database restart and worker replacement. Step 55 history reconciled with the recovered aggregate. Existing history matched its pre-run snapshot. No gate commands were created. |

Submitted for Step 56 completion approval for isolated development. Production requirements remain open.

## Step 58.2 facial enrollment smoke check

Use the pinned vision environment and models with the existing activation dependencies and the isolated HTTPS test pins `fastapi==0.168.4` and `uvicorn==0.58.0`. [Setup](../vision/README.md)

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 23 -AdministratorLoginOnly -RoleAdministrationOnly -FacialEnrollmentOnly -ActivationPython $visionPython
```

**Passed** on disposable PostgreSQL 17.12 and Python 3.11.9. The synthetic HTTPS test verified independent explicit confirmation, wrong session, subject, request and consent rejection, changed policy and expired evidence denial before opening capture, real YuNet and SFace inference, exact AES-256-GCM envelope binding and safe metadata. It exercised receipt failure and clean retry, evidence replay, evidence supersession and withdrawal during capture, custody outage and restricted database grants. The migration prefix reran safely with all 23 application tables and forced RLS preserved. No gate command or physical camera operation occurred. The disposable cluster and credentials were removed. The separate Step 52 focused suite and 23 existing vision checks passed. The consolidated suite below reuses this smoke check.

## Step 58.3 consolidated facial enrollment acceptance

Use the pinned local vision environment and disposable PostgreSQL harness. The consolidated runner reuses the 58.2 HTTPS and audit rollback checks on the same migration prefix.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 23 -AdministratorLoginOnly -RoleAdministrationOnly -FacialEnrollmentOnly -FacialEnrollmentAcceptance -ActivationPython $visionPython
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 18 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricManagementOnly -BiometricManagementAcceptance -ActivationPython $visionPython
& $visionPython -B -m unittest discover -s tests/vision -v
```

**Passed on 2026-12-24.** Consolidated acceptance through 0023 and the Step 52 database and HTTPS regression through 0018 both passed on disposable PostgreSQL 17.12 and Python 3.11.9. All 23 vision tests passed, including real extraction on the pinned models, timeout, cancellation and child cleanup. Both PostgreSQL prefixes reran safely. The 23 application tables and forced RLS passed verification, and the disposable cluster directories and credentials were removed.

| Area | Verification |
|---|---|
| Complete enrollment and proof binding | The real HTTPS flow independently authenticates the synthetic subject, records affirmative confirmation, captures a procedural frame, runs YuNet and SFace, seals a normalized 512-byte payload and commits it with a protected receipt. Cross-tenant, wrong-subject, wrong-session, wrong-consent and substituted-request attempts fail. |
| Exact cutoffs and one-use enforcement | Probe one microsecond before and exactly at each authoritative evidence, consent and session cutoff. Cross an evidence deadline during an observed tenant-lock wait. Release two authenticated persistence transactions waiting on the same tenant lock and verify one committed template and receipt. |
| Lifecycle and historical consistency | Use separate authenticated connections to observe both committed orderings against withdrawal, renewal and account deletion. Verify closed consent retains its history, stale evidence inserts no template, and any earlier committed template is removed with its protected receipt preserved. |
| Rollback, outages and reconciliation | Inject failure in the protected receipt insert and retry the same proof after rollback. Time out a blocked synthetic frame read, stop and restart the disposable database, and exercise custody loss. Drop an actual successful worker reply at the HTTPS boundary, reconcile authorized metadata to the protected receipt, then verify the original proof cannot open capture again. The vision suite separately exercises explicit supervisor cancellation, busy admission, source cleanup and child reaping. |
| Privileges and sensitive data | Inspect exact executable API routines for each authenticated service, attempt direct table and internal routine access and owner assumption, and check foreign-tenant visibility under forced RLS and context cleanup on connection reuse. Check protected receipt fields, allowlisted metadata, and audit and PostgreSQL logs for synthetic credentials, tokens, embedding, envelope and key canaries. |
| Backward compatibility | Rerun the Step 52 consolidated biometric suite and the existing vision tests. Use real terminal mutual TLS to obtain password-based authorization for the same subject before and after biometric lifecycle changes. Compare prior decision rows and check that no dashboard session or gate command is created. |

Two test-fixture corrections were required. The timed-out source no longer waits on a shared condition that could wait for acknowledgement from a terminated child. The redaction check treats the Step 53 setup evidence UUID as an authorized protected audit reference and still checks the subject token and password as secrets. Both corrections were verified on a fresh disposable cluster.

## Step 59.1 recognition reader and custody smoke check

Use the existing supported Python environment and a disposable PostgreSQL target. This package exercises privately scoped candidate reads and custody with synthetic vectors.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 24 -AdministratorLoginOnly -RoleAdministrationOnly -FacialRecognitionOnly -ActivationPython $visionPython
```

**Passed on 2026-12-24** on disposable PostgreSQL 17.12 and Python 3.11.9. A loopback mutual TLS fixture established camera identity. The reader rejected terminal identity, cross-tenant substitution, a wrong fingerprint, expiry, retirement and an inactive point. Exact routine grants, forced RLS on all 23 tables and connection context cleanup passed.

The suite checked empty, 1,000-row and 1,001-row eligible sets, legacy template exclusion, consent expiry and policy mismatch, account inactivity and rejection of stale snapshots after candidate or ciphertext changes. The separate custody process matched a real encrypted synthetic fixture and accepted a bounded 1,000-template job. It rejected metadata, key and envelope substitutions, invalid normalization, non-finite components, excess candidates and unsupported operations. Its reply contained only the outcome and optional subject reference. No access decision or gate command was created.

The harness reapplied the full prefix through 0024 and verified a safe rerun. The migration grants the existing device verifier while acting as that routine's owner. The separate [Step 58.2 enrollment smoke check](#step-582-facial-enrollment-smoke-check) also passed. Both disposable clusters and temporary credentials were removed.

## Step 59.2 recognition pipeline smoke check

Use the [pinned vision environment and model setup](../vision/README.md) and disposable PostgreSQL.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 24 -AdministratorLoginOnly -RoleAdministrationOnly -FacialRecognitionOnly -RecognitionPipelineOnly -ActivationPython $visionPython
```

**Passed on 2026-12-24** on disposable PostgreSQL 17.12 and Python 3.11.9. The focused package used a mutual TLS test camera, actual YuNet and SFace inference on a procedural frame and disposable tenant keys. It verified all three scored outcomes and observed the final SQL advisory lock wait before committing a first candidate, a competing candidate, or expired consent. Each change caused the original result to be discarded.

The checks also combined database contention with a stalled capture to verify the five-second total deadline, non-queuing admission, cancellation during a database wait, private reader loss and recovery, and unavailable custody keys. The first runs hit the deadline during cold worker imports. Starting the private reader and custody processes before admission resolved that failure while leaving the full deadline in force on each attempt. No decisions or gate commands were generated. The migration prefix reapplied safely and the disposable cluster was removed.

The Step 58.2 enrollment and Step 54.1 terminal password/access decision smoke suites also passed on separate disposable clusters. All 23 vision checks passed, including the three-frame cap, capture cancellation and cleanup. Step 59.3 retains consolidated lifecycle coverage and performance benchmarking.

## Step 59.3 consolidated recognition acceptance

The functional package passed on disposable PostgreSQL 17.12 using synthetic users, verified test camera certificates, disposable keys and the pinned vision fixtures.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 24 -AdministratorLoginOnly -RoleAdministrationOnly -FacialRecognitionOnly -RecognitionConsolidated acceptance -ActivationPython $visionPython
```

| Area | Required evidence |
|---|---|
| Identity and database access | Verify certificate-derived tenant and camera identity, wrong device type, expired or retired identity, inactive parent facilities, cross-tenant substitution, exact routine grants, forced RLS and cleared context after connection reuse. |
| Eligible set and custody | Cover empty, single, 1,000 and 1,001 eligible templates and verify overflow returns no partial set. Exercise legacy unbound rows, wrong purpose, affected policy, expired consent, corrupted envelopes and substitutions of tenant, subject, consent, binding UUID, profile and key reference. |
| Concurrency | With separate authenticated transactions, observe the tenant-lock wait in both orderings against withdrawal, renewal, removal and account deletion. Check consent expiry immediately before and at the deadline and after a lock wait. Exercise competitor insertion and removal, including an unchanged best subject. |
| Failures and boundaries | Test cancellation, bounded admission, timeouts and database or custody restart; verify no result is released from stale work. Inspect bounded internal responses and diagnostics for data disclosure. Verify password fallback and existing history and confirm that recognition issues no sessions, authorization proofs, decisions or gate commands. |

Reuse verified Step 52, Step 57 and Step 58 evidence where the contracts are unchanged. [Implementation design](../../docs/DECISIONS.md#step-59-implementation-design), [performance plan](../vision/README.md#step-593-recognition-performance-check)

The new run observed eight lifecycle interleavings with independently authenticated writers and an observed tenant advisory-lock wait. When revalidation came first, the private match was valid at that transaction and a fresh attempt excluded the invalidated template. When the mutation came first, the original result was suppressed. Adding an opposite-scoring competitor also invalidated the original result, even though a fresh attempt selected the same subject. The consent predicate accepted one microsecond before expiry and denied at equality. A separate attempt waited on the final tenant lock through expiry and returned unavailable.

The harness stopped and restarted PostgreSQL, verified fail-closed behavior and a fresh result after recovery, checked synthetic key and embedding canaries in audit metadata and PostgreSQL logs, and confirmed recognition child processes exited. An existing password decision row was preserved and no gate command was created. Password fallback was verified by the existing Step 54.1 regression. The package also reuses Step 59.1 evidence for cross-tenant isolation, exact grants, envelope and key substitutions, and the 1,000/1,001 boundary. It reuses Step 59.2 evidence for cancellation, the shared deadline, reader loss and missing custody keys. No older test result is counted as a new run.

The benchmark exposed a cleanup defect after a large custody exchange timed out. The fix stops the peer before joining the IPC exchange and detaches the process before disposing of its handles. The focused Step 59.2 suite passed again with a new blocked 1 MiB request test, which verified the timed-out worker was reaped and detached and that repeated cleanup succeeded. [Benchmark incident and timings](../vision/README.md#step-593-recognition-performance-check)

The latency follow-up reran `-RecognitionPipelineOnly` and `-RecognitionConsolidated acceptance` using the preinitialized capture worker. The focused checks observed capture and database cancellation, fail-closed dependencies, and a stalled source competing with database lock time for the same five-second budget. A timed-out or cancelled capture worker was reaped and replaced before a fresh attempt succeeded. Consolidated acceptance again passed all eight lifecycle orderings, restart and history preservation. The shortened expiry fixture verified the revalidation query was still waiting when consent expired, before releasing the tenant lock. All 25 vision checks passed, including unverified artifact rejection before source opening and a fresh source, three-read limit and cleanup on consecutive jobs. [Capture design and timings](../vision/README.md#preinitialized-capture-worker-rerun)

The existing Step 58.2 enrollment smoke check through 0023 and Step 54.1 terminal password/access decision smoke check through 0020 also passed on separate disposable PostgreSQL 17.12 clusters. All test clusters were removed.

## Step 60.1 focused isolated head-turn checks

Use the pinned Python and synthetic vision environment. The focused database harness reuses the authenticated test camera, restricted reader and disposable key custody.

```powershell
& $visionPython -B -m unittest discover -s tests/vision -v
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 24 -AdministratorLoginOnly -RoleAdministrationOnly -FacialRecognitionOnly -RecognitionPipelineOnly -ActivationPython $visionPython
```

The focused PostgreSQL 17.12 run passed with the pinned YuNet and SFace models. The procedural neutral, prompted turn and neutral return reached matching. Static, wrong-direction and missing-return fixtures suppressed custody calls and returned bounded failures. Snapshot revalidation, timeout, cancellation, outage recovery and non-queuing admission passed through the challenge-integrated entry point. No access decision or gate command was created. Consolidated presentation-attack acceptance and performance measurement belong to 60.2.

The Step 58.2 enrollment and Step 54.1 terminal password authorization smoke checks passed on separate disposable PostgreSQL clusters. Production liveness accuracy, accessibility and latency with human response remain open.

All 28 vision checks passed in the serial run. Two legacy capture checks hit their deadline during the initial overlapping run. The serial rerun kept the original deadlines and verified both synthetic turn directions, provisional geometry boundaries, continuity, three reads per passing challenge and rejection of stale or substituted private replies. All disposable clusters were removed.

## Step 60.2 consolidated isolated acceptance

Run the vision suite and the Step 60.1 focused command above, then run the disposable database harness through 0024 with `-FacialRecognitionOnly -RecognitionConsolidated acceptance`. Use the pinned models, procedural frames, synthetic identities and disposable keys. Reuse verified Step 59.1 exact grants and forced RLS, and the Step 54.1 password fallback regression. The consolidated fixture checks that recognition preserves existing password access history and creates neither a session nor a gate command. [Benchmark protocol](../vision/README.md#step-602-serial-liveness-benchmark)

The serial focused run on PostgreSQL 17.12 verified a valid challenge followed by `MATCH`, `UNKNOWN` or `AMBIGUOUS`. Static, wrong-direction, prematurely turned baseline, missing return, discontinuous track, multiple faces, malformed input and low-quality observations suppressed custody calls. A substituted tenant was denied before opening the source. Timeout and cancellation reaped blocked workers. A fresh attempt succeeded after replacement. No gate command or access decision was recorded.

The lifecycle suite with liveness enabled passed all eight committed orderings against withdrawal, renewal, removal and deletion. Exact consent expiry, an observed expiry during a lock wait, a changed candidate set with an unchanged winner, database restart, cleanup and redaction also passed. The password history row remained identical and the authentication session count remained constant. The Step 54.1 terminal fallback regression from 60.1 was reused. The outage fixture's expected connection timeout surfaced during the restart test, and a fresh attempt recovered.

The four liveness-specific vision tests passed, including exact final-frame acceptance just before the deadline, rejection at equality, non-increasing sample times, both turn directions and stale or substituted replies. The first vision run caught an error in the new clock test fixture, corrected before rerunning. An interrupted full rerun passed 27 of 29 checks and hit two unchanged legacy capture deadlines. Both legacy checks then passed a targeted serial rerun with the original limits. The benchmark and both database acceptance clusters were removed.

## Step 61.1 focused biometric authorization

Use the pinned models, synthetic identities and frames, and disposable keys and database.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 25 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -ActivationPython $visionPython
```

The focused run passed on disposable PostgreSQL 17.12. Migration 0025 applied once and reran with no pending migrations. The fixture exercised real mutual TLS identity, private capture, liveness, custody and the authorization worker. It verified bound `GRANTED` and `DENIED` decisions, selection of the supporting template, redacted receipt shape, exact role permissions, stale candidate sets, expired or substituted inputs, audit rollback and replay after an injected lost response following a committed grant. It also verified 23 application tables with forced RLS and zero new gate commands or dashboard sessions. The initial runs exposed a missing audit helper execution grant and a fixture connection that depended on a password file cleared for private worker startup. The final run passed after both corrections.

The Step 54.1 focused terminal password regression passed separately on disposable PostgreSQL 17.12. `python -B -m unittest discover -s tests/vision -v` passed all 29 tests using the pinned models. The harness stopped the clusters and removed their directories and credentials. [Consolidated acceptance](#step-612-consolidated-biometric-authorization)

## Step 61.2 consolidated biometric authorization

Use the pinned models and run the fixture serially on disposable PostgreSQL 17.12. This mode includes the focused fixture for valid grants and denials, substituted input, exact database privileges, audit rollback and lost-response replay. The existing 29 vision tests and Step 54.1 terminal password fallback run are supporting evidence from 61.1.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 25 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -BiometricAuthorizationAcceptance -ActivationPython $visionPython
```

The extra fixture queues independent authenticated connections and checks advisory-lock waits before allowing either transaction to commit. Its race matrix covers both commit orders against permission suspension, consent withdrawal and renewal, template removal and account deletion. A permission change that wins the race produces a current denial. Lifecycle changes that invalidate the matching snapshot produce no decision. It also checks a simultaneous replay, attempt and consent expiry, camera substitution, a changed candidate set with the same winner, worker replacement, a guarded PostgreSQL restart at the authorization handoff, password history preservation and zero gate commands or new dashboard sessions.

The final serial run passed on PostgreSQL 17.12 and reran migration 0025 with no pending work. All ten queued lifecycle orderings passed. The simultaneous replay produced one committed decision and one protected receipt. Attempts starting at expiry or expiring during the lock wait produced no decision. The consent projection accepted one microsecond before expiry and rejected equality. Authorization also rejected consent that expired during a lock wait. The injected database outage logged an expected pool timeout and the next fresh attempt succeeded after restart. The original password history row was identical after recovery. The first run exposed a missing template-administrator test role mapping. Correcting the fixture required no production code or migration changes. The harness stopped the clusters and removed their directories and credentials. Step 61 awaits isolated completion approval.

## Step 62.1 isolated gate command checks

Use pinned models, synthetic identities and frames, disposable keys and PostgreSQL 17.12. Run the checks serially.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 26 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateCommandOnly -ActivationPython $visionPython
```

The final run passed and a migration rerun found no pending work. The fixture exercised mutual TLS password verification and liveness-backed synthetic biometric authorization, exact controller and proof bindings, decision-only compatibility for both methods, withholding when two controllers were eligible, repeated acknowledgement and proof replay, and the two-second cap. It verified microsecond schedule projections and DST transitions, expiry of a face command, cancellation after permission or subscription suspension and credential revocation, proof clearing, restricted simulator grants and rollback on injected queue and acknowledgement audit failures. The simulator created zero physical gate events or new dashboard sessions. Initial runs caught a routine ownership and device helper grant issue. The harness stopped the clusters and removed their directories and credentials. Consolidated concurrency and recovery acceptance remain in 62.2.

## Step 62.2 consolidated isolated gate command acceptance

Use the same serial disposable command as 62.1. The harness runs the focused cases together with independent authenticated transaction races. The race fixture waits for an observed PostgreSQL advisory lock before the leading transaction commits. The test uses the existing two-second command expiry and waits out the terminal rate window when needed. Keep physical transport disabled throughout.

The final PostgreSQL 17.12 run passed and migration 0026 reran with no pending migrations. A concurrent password proof replay produced one command and concurrent simulator acknowledgement produced one audit receipt. All six observed transaction orderings passed for permission suspension, subscription revocation and consent renewal. A command that expired during an observed lock wait could not be acknowledged. A verified controller at a different point, a foreign tenant and a substituted fingerprint could not retrieve the command state. The final run also passed template removal, source-camera retirement, credential revocation, audit rollback, lost-response replay suppression, worker replacement and disposable database restart. `CLOSE` and `STOP` history was unchanged, and the run created zero physical gate events or dashboard sessions.

The first attempts exposed a fixture sharing one acknowledgement deadline across success and injected failure, and a serial run that reached the existing 12-attempt terminal limit. The fixture now uses separate fresh commands and waits for the existing rate window. No production code, migration or security limit changed. The disposable clusters and credentials were removed. Step 62 awaits final management approval.

## Step 63 isolated manual gate acceptance

Run on disposable PostgreSQL 17.12 with the pinned vision environment, synthetic identities and disposable certificates. The harness applies and reruns migration 0027, then checks the manual HTTPS and simulator paths and the existing focused automatic password and biometric command paths.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 27 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -ManualGateOnly -ActivationPython $visionPython
```

The manual fixture uses separate authenticated connections to observe advisory-lock waits before releasing the leading transaction. It tests duplicate requests and acknowledgements, both acknowledgement orderings against session, capability and account revocation, and cutoff checks after waiting. The failure fixtures inject audit errors, discard a response after commit, restart only the disposable PostgreSQL cluster, and exercise a replacement private worker. Hardware dispatch is disabled throughout.

The final serial run exited successfully on PostgreSQL 17.12. Migration 0027 reran with no pending migrations. All three protected HTTPS operations used exact controller, point, actor and session bindings, bounded reasons and a response allowlist. A foreign tenant, wrong controller or point, extra fields, wrong operation reasons, stale authority and unauthorized database roles were rejected. Concurrent creation produced one command and one request receipt. Concurrent acknowledgement produced one committed transition and receipt. All six observed orderings against session, capability and account revocation passed. The fixture also covered the two-second cap, JWT and session limits, exact MFA cutoff, expiry while waiting on the tenant lock, terminal replay, atomic audit failure, lost-response reconciliation and recovery after database and worker outages.

The Step 62.1 automatic password and biometric compatibility suite passed in the same cluster after the manual checks. Manual operations created zero physical gate events and left the automatic access history intact. Initial runs found a missing tenant-context helper grant and an incomplete lifecycle fixture connection, both corrected. An intermediate automatic synthetic attempt failed and passed on the final serial run with unchanged limits. The injected audit and outage errors were expected. The harness stopped the disposable clusters and removed their directories and credentials. Step 63 awaits final management approval.

## Step 64 isolated gate outcome acceptance

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 28 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateOutcomeOnly -ActivationPython $visionPython
```

Use pinned synthetic vision fixtures, disposable controllers and PostgreSQL 17.12. The fixture verifies manual commands, exact start eligibility, monotonic movement, passage, obstacle and fault behavior, local simulated egress under outage, and protected start and completion outcomes. Separate authenticated connections demonstrate observed waits before competing start, outcome and observation transactions commit. Verify substitutions, replay, atomic audit rollback, exact expiry during a lock wait, guarded database restart, and late unknown outcome rejection. The automatic fixture reuses the password and biometric authorization paths through simulator outcome recording.

The serial run passed both the manual/concurrency fixture and the automatic password and biometric outcome fixture. Migration 0028 reran with no pending work. Each competing start and outcome produced one receipt, and observation retry preserved a single event. One injected automatic queue audit error was expected. No real hardware, identities or biometrics were used. The disposable cluster and its credentials were removed. Step 64 awaits final management approval.

## Step 65 isolated gate history acceptance

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 29 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -ActivationPython $visionPython
```

The fixture uses disposable PostgreSQL 17.12, a protected HTTPS operator session, legacy history rows and an actual Step 64 synthetic completion. It exercises both history endpoints, page and filter boundaries, cursor binding, live MFA and capability checks, representative plans, protected receipts, rollback and restart recovery. No hardware adapter is used.

The final run passed. Migration 0029 reran with no pending migrations. Both endpoints returned 50 plus seven records across identical timestamps, with inclusive lower and exclusive upper boundaries. Live capability, expired MFA after an observed lock wait, different tenant, endpoint, filters, time range and fabricated cursor checks passed. Both tenant/time and tenant/point/time indexes were observed for commands and events in representative owner-role plans. Injected audit failure rolled back the read receipt, and existing cursors worked after PostgreSQL and the private worker were replaced. Authorization history remained separate, and history reads left command, event, access and session records unchanged. The first run caught a fixture parameter collision between command status and HTTP response status, corrected before the final pass. The disposable cluster and credentials were removed. Step 65 awaits final management approval.

## Step 66 isolated administration browser acceptance

Install and build the frontend using the [workspace instructions](../../frontend/README.md). From the repository root run the disposable browser harness.

```powershell
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 29 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 66 -ActivationPython $python
```

Node 22.20.0 and npm 10.9.3 reproduced the pinned build using `npm ci --offline --ignore-scripts --no-audit --no-fund` and `npm run build`. Chrome 159.0.8154.113 used the real protected API and independently authenticated workers on disposable PostgreSQL 17.12. The suite passed keyboard and mobile layout checks, wrong origin and missing CSRF denial, wrong tenant denial, real TOTP sign-in, generic failure and recovery, cookie attributes, storage checks, two-tab refresh rotation, logout, server-side revocation and late refresh fencing. The first fixture run required an import order correction. The harness removed the cluster and its temporary credentials.

## Step 67 isolated administration dashboard acceptance

Build the frontend, then run the Step 66 disposable browser command with `-BrowserStep 67`. The test uses a genuinely activated browser session and seeded decisions and history, including a Step 64 outcome created through the real command and simulator routines. It compares protected API results and browser views and checks that reads preserve command, event and session counts.

The Chrome run on disposable PostgreSQL 17.12 passed. It reconciled 52 decisions with the API response (51 granted, one denied), exercised the IANA reporting zone, filtered and empty views, and paged identical timestamps as 50 plus two rows. The command and event views showed the simulated outcome, separately from authorization. Changed filters discarded a pending result. Foreign tenant and substituted cursor requests were denied, and the browser displayed dependency unavailability, stale MFA and missing capability states. Corrections covered explicit field labels and an exact browser selector. The disposable cluster and credentials were removed.

## Step 68 isolated browser gate console acceptance

Build the frontend and run the disposable browser command with `-BrowserStep 68`. The test fixture opts in to the manual console and runs the existing private simulator on a verified synthetic controller. The browser uses only protected facility, manual command and history APIs. The fixture compares the actual PostgreSQL command and event records after the browser demonstration. Physical dispatch remains disabled.

The final Chrome and PostgreSQL 17.12 run passed. The browser verified invalid TOTP denial, tenant and point isolation, mandatory reasons, explicit confirmation, cancellation before submission, and duplicate-click suppression. The committed-response loss and a five-second browser timeout each required an explicit action with the same request UUID. Simulated `OPEN`, `CLOSE` and `STOP` produced three terminal commands and three matching `SIMULATED` events. One intentionally unacknowledged command expired for browser display. Stale MFA denied a later request. The browser could not call private simulator routines, and no automatic access decision was created by the console. The Windows loopback listener logged socket resets during the run. Both assertions and cluster cleanup completed successfully.

Steps 66 and 67 also passed serial reruns on the final bundle. The default composition kept the manual console disabled. All disposable clusters and temporary credentials were removed. The three tested checkpoints await final management verification.

## Step 69 isolated People browser acceptance

Build the frontend and run the disposable browser command above with `-BrowserStep 69`. The scenario exercises protected search and paging, profile and role revisions, both contact channels, confirmed deletion, denial states and a deliberately lost reply after commit. The fixture checks protected audit counts, encrypted channel isolation and preservation of access history using synthetic records.

The frontend production build and Chrome acceptance passed on disposable PostgreSQL 17.12. The browser verified a 50+1 roster, profile and role assignment, protected administrator and cross-tenant denial, a stale revision, email and WhatsApp isolation, confirmed suspension, reactivation and soft deletion, expired MFA and unavailable service. A profile reply lost after commit required a read of the affected profile and produced one write. PostgreSQL confirmed the exact successful audit counts, encrypted contact storage and preservation of the historical decision. The fixture advanced its synthetic admission clock to model pacing across the existing request window and awaited each contact response. The cluster and its credentials were removed. [Final frontend regressions](#step-71-isolated-entitlements-browser-acceptance)

## Step 70 isolated Facilities browser acceptance

Build the frontend and run the disposable browser command with `-BrowserStep 70`. Chrome exercised all fifteen facility routes, including a 50+1 location page, all three editors, authorized parent filters, invalid and schedule-blocked time-zone changes, stale revision denial, inherited inactivity, deactivation and unavailable-service recovery. It denied foreign parents and IDs, expired MFA and a separate operator session without `manage_locations`.

The production build and suite passed on disposable PostgreSQL 17.12. The database recorded exactly three creates, four updates and three deactivations. The affected pending automatic OPEN was cancelled. CLOSE, STOP, the historical access decision and the emergency egress record were preserved. The run exposed and verified a fix for a valid facilities page exceeding the worker's generic IPC response limit. The dedicated worker now matches the caller's bounded 128 KiB budget. The disposable cluster and credentials were removed.

## Step 71 isolated Entitlements browser acceptance

Build the frontend, then run the disposable command with `-BrowserStep 71`. Append `-BrowserRegressions` to rerun Steps 66–70 serially on the same bundle with fresh synthetic tenants and sessions. The fixture uses the existing restricted workers on PostgreSQL 17.12 through migration 0029.

The Chrome scenario passed all three workflows. It checked a 50+1 plan page, exact decimal prices and currency validation, finite and indefinite terms, adjacent renewals, non-revoked overlap denial, and dependency-sensitive retirement. It verified direct and plan grants, immutable binding, all-day, daily and overnight displays, IANA zone output and preservation of six-digit timestamp precision across the spring DST offset change. It also checked stale and foreign scope denial, expired MFA, a separate session missing the permission capability, service recovery and explicit reconciliation after a lost plan update reply. PostgreSQL confirmed exact successful audit counts, one committed uncertain edit and cancellation limited to the affected automatic OPEN. Manual OPEN, CLOSE and an unrelated automatic OPEN remained pending.

Existing Step 49.2, Step 50.2 and Step 54.2 suites remain the evidence for exact backend interval and DST eligibility rules, transaction interleavings and default-denial behavior. The browser test verifies the management inputs, returned status, and persistence through those APIs.

The final production bundle passed `-BrowserStep 71 -BrowserRegressions` in Chrome on disposable PostgreSQL 17.12. Steps 66–70 verified sign-in and refresh, dashboard reads, simulator-only manual gate outcomes, People and Facilities in sequence after the Entitlements scenario. The Windows loopback listener logged socket resets during the console run. All assertions and cluster cleanup passed. No schema or migration files were changed.

A focused repeat of `-BrowserStep 71` also passed with explicit keyboard activation, the empty plan results state, and the server-derived expiry of the closed indefinite predecessor. Its disposable cluster and credentials were removed.

## Step 72 isolated Roles browser acceptance

The production build and `-BrowserStep 72` passed in Chrome on disposable PostgreSQL 17.12. The browser used server role paging, inspected a protected system role, created and updated a custom role, assigned it in People and verified that deletion required removal of the user reference. It exercised stale and foreign IDs, reserved delegation denial, missing capability, expired MFA and a lost reply after commit. PostgreSQL confirmed one committed edit, exact successful audit receipts and revocation of both seeded affected session families. Reuse Step 45.2 evidence for lock ordering, rollback, last-administrator protections and live authorization after role changes. The disposable cluster and temporary credentials were removed.

## Step 73 isolated Devices browser acceptance

The build and `-BrowserStep 73` passed in Chrome on disposable PostgreSQL 17.12. The suite verified a 50+1 device page, facility/type/status filters, registration and immutable bindings, stale revisions, fresh MFA and capability denial, foreign and inactive points, a lost grant reply, explicit reissue and dismissal of the transient secret. A separate synthetic device redeemed the browser-authorized grant with TLS 1.3. The listener denied an expired grant, a substituted fingerprint, replay and identity on the same TLS connection after retirement. PostgreSQL confirmed exact audit counts, cancellation of the originating device's pending automatic OPEN, and preservation of CLOSE, STOP and access history. Step 51.2 supplies unchanged concurrency and rollback evidence. The cluster, disposable certificates and temporary credentials were removed.

## Step 74 isolated Biometrics browser acceptance

Build the frontend and run the isolated migration 0029 browser command with `-BrowserStep 74`. Add `-BrowserRegressions` to rerun Steps 66–73 serially against the same bundle with separate synthetic data and sessions.

Chrome passed administrator metadata and removal and separate loopback subject sign-in, grant, renewal, withdrawal and supervised synthetic enrollment. It checked origin/CSRF boundaries, administrator token and cross-subject substitution, single-use evidence, duplicate clicks, safe metadata fields, empty subject browser storage, stale removal denial and recovery through authorized metadata. Fault scenarios covered the subject provider, an unusable synthetic frame, unavailable custody, audit rollback and a committed enrollment with a lost reply. The browser blocked a new action after an unknown result. PostgreSQL checked five capture attempts, exactly two successful encrypted templates with binding validation, protected receipt counts, and removal or withdrawal of all tested templates. Withdrawal cancelled the affected face-based OPEN while the password OPEN and STOP remained pending.

The prior Step 52.2 and Step 58.3 evidence covers exact expiry and lifecycle races, encryption and restricted worker boundaries. The browser run used their existing provider and custody fixtures, with synthetic images and disposable TLS and PostgreSQL. Corrections to the test harness included avoiding duplicate temporary logins and using an explicit label for the subject consent-action selector.

The final production build and `-BrowserStep 74 -BrowserRegressions` passed. Steps 66–73 reran serially after Step 74, including the device TLS 1.3 and simulation-only gate checks. Windows reported loopback socket resets during browser teardown. Assertions passed and the disposable cluster, key material and temporary credentials were removed. Migrations and the existing database were unchanged.

## Step 75 notification preference and history acceptance

Build the frontend and use the disposable browser harness with `-ThroughMigration 30 -BrowserStep 75` and the preceding administrator, role and gate history suite switches. The rerun passed on PostgreSQL 17.12 through 0030. HTTPS exercised all four channel combinations, verified destinations across a synthetic inbox, wrong subject/channel and replay denial, expired verification, concurrent revision checks and grant separation. One opt-out cancelled all 51 affected jobs and re-opt-in did not revive them. Injected audit failure rolled back opt-out and cancellation. A changed encrypted destination invalidated the earlier challenge and consent. Chrome verified subject preferences and administrator history, including a 50+1 page, channel filter, limited metadata and transient browser authentication. The disposable cluster and credentials were removed.

## Step 76 notification delivery acceptance

Run the isolated gate-history harness through migration 0031 with `-BrowserStep 76`. PostgreSQL 17.12 applied and reran 0031. Tests used real loopback SMTP and HTTP plus authenticated worker pools, isolated custody and signed HTTPS receipt callbacks. The suite passed all four channel combinations, eight event types, a separately spawned poller, lease expiry and competing claims, deduplication, exact one- and five-minute retry scheduling, live permission loss, and opt-out on an in-flight job. A provider disconnect and a simulated post-handoff crash both remained unknown without a second send. Verified callbacks recovered the provider outcome, refused the wrong route and signature, deduplicated and preserved status on reordered events. Temporary infrastructure and credentials were removed. The mock HTTP provider validates the WhatsApp request contract shape. External provider approval and interoperability remain production work.

The final Step 76 checkpoint also rejects authenticated receipts for jobs cancelled before any provider handoff. This case reproduced against the initial migration revision and passed on a fresh cluster with the corrected migration.

## Step 77 terminal password browser acceptance

Build the frontend and run the disposable gate-history harness through 0031 with `-BrowserStep 77`. The Chrome and disposable PostgreSQL 17.12 scenario exercised independently authenticated enrollment and revocation, protected administrator denial, and the separate terminal browser over real device mutual TLS 1.3. It checked wrong passwords, rejected device type and caller-selected point, permission denial at a different point, duplicate-click suppression, transient browser credentials, and a response lost after authorization committed. It verified three recorded decisions with exact device/point bindings, an Argon2id credential revoked by the subject, denied replay and zero new dashboard sessions or gate commands. The subject had no biometric consent. Existing Step 53.2 and Step 54.2 evidence covers expiry, admission, observed authorization races and transaction rollback.

Focused regressions passed on separate disposable PostgreSQL 17.12 clusters through 0019 with `-TerminalPasswordOnly` and 0020 with `-AccessDecisionOnly`. Both also used `-AdministratorLoginOnly -RoleAdministrationOnly`. The checks exercised the existing subject enrollment, proof replay denial, observed revocation and expiry, atomic access decisions, restricted database roles and audit rollback.

The final TypeScript and Vite build passed with `npm run build --prefix frontend`. The integration harness passed with `-ThroughMigration 31 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 77 -BrowserRegressions`, running Step 77 and then Steps 66–76 serially against the final bundle. Windows emitted connection-reset messages during browser and worker teardown. The harness exited zero and confirmed that the PostgreSQL cluster and its disposable credentials were removed.

## Step 78 facial terminal acceptance

The pinned CPU vision environment and `-ThroughMigration 31 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 78` passed against disposable PostgreSQL 17.12 and Chrome. The suite used real TLS 1.3 mutual authentication, pinned models and synthetic frames. It exercised keyboard submission, invalid fields, exact allowlisted decisions, live permission denial, a granted decision, an inconclusive challenge, concurrent admission, browser cancellation observed by the supervised pipeline, timeout, denied replay, wrong and revoked devices, withdrawal and password fallback. PostgreSQL recorded two face decisions and one password decision, zero extra sessions, and zero gate commands. Earlier Step 59–61 evidence covers ambiguous matching, three-frame enforcement and uncertain transaction commits.

Chrome action-to-status latency was 1,099 ms for the grant and 1,320 ms for the denial. The corresponding private pipeline timings were 1,078 and 859 ms. The grant difference was approximately 21 ms for the browser, loopback transport and response handling combined. The denial difference includes an intervening fixture permission setup and cannot isolate transport. The stalled attempt returned in 5,048 ms at the browser. These observations are local samples, with the existing isolated NFR01 benchmark retained separately. A Playwright response check was corrected and rerun. The final harness exited zero and removed the disposable cluster and credentials.

## Step 79 reproducible local startup acceptance

`pwsh -File Start-FaceAccessDemo.ps1 -IsolatedSimulation -Smoke` passed on Windows with the committed Python pins, a clean frontend dependency install, verified model artifacts and PostgreSQL 17.12 through migration 0031. A first launch and fresh relaunch served all four loopback HTTPS interfaces with certificate verification. The smoke run also performed protected password and TOTP administrator login. An occupied administrator port failed after temporary workers started, and the harness removed the cluster and credentials. A missing model directory failed before cluster initialization. The dependency check caught an installed FastAPI patch version that differed from the existing repository pin. Installing the committed pin and invoking `npm.cmd` explicitly on Windows resolved startup. No migrations or application table changes were needed.

A temporary clean worktree at `49a0188` also passed `-Smoke`, including frontend install and build, fresh database initialization, certificate-verified readiness, protected administrator sign-in and cleanup. The worktree was removed afterward.

## Step 80 integrated isolated demonstration

`pwsh -NoProfile -File Start-FaceAccessDemo.ps1 -IsolatedSimulation -Verify` passed with the pinned frontend and Python environment, actual Chrome, local HTTPS and mutual TLS, synthetic vision inputs, and disposable PostgreSQL 17.12 through migration 0031. The launcher uses the same composition as the interactive walkthrough. It applied all 31 migrations and verified a safe rerun.

- The browser performed administrator TOTP sign-in, user creation, zone permission assignment, independent consent confirmation, supervised synthetic enrollment, and password setup. The subject withdrew consent and the terminal offered password fallback after denying a new face check.
- Four protected reports reconciled exactly with PostgreSQL. They contained two authorized decisions (face and password), an automatic simulated OPEN bound to the face decision, and a manual CLOSE blocked by an obstacle. Two persisted gate events carried simulated provenance. The denied face attempt and decision-only password fallback created no additional command. The enrollment audit recorded one successful persistence, and withdrawal removed the template.
- Both destinations were verified and both channels explicitly opted in over protected HTTPS. Two local SMTP sends were accepted. Two WhatsApp fixture handoffs dropped their replies and produced bounded uncertain outcomes, with one call per notification and no duplicate send. The terminal and simulator continued working during the outage.
- The final serial regression used `-ThroughMigration 31 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 78 -BrowserRegressions` and passed Steps 78, then 66–77. The walkthrough reuses earlier AES-GCM, command replay and independent emergency egress evidence. The integrated and regression harnesses exited zero and removed temporary clusters and credentials. Windows emitted connection-reset diagnostics during teardown.

The walkthrough initially exposed a role-picker test issue and synthetic provisioning consuming the reviewer rate-limit window. Corrections use the existing role pagination, separate the fixture provisioning window from normal admission, and bound history reads. The test harness checkpoint array was also corrected and the regression package rerun. External provider assurance, physical camera and gate validation, production liveness and recognition calibration remain separate release gates.

## Step 85 software controller acceptance

Build `firmware/gate_controller.c` and `tests/firmware/gate_host.c` as a native executable with the `firmware` include path and MSVC `/std:c17 /W4 /WX`. Run `Invoke-TenantIdentityIntegration.ps1` with `-ThroughMigration 28 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateOutcomeOnly -SoftwareControllerExecutable <path>` and the pinned activation Python environment. The optional executable selects the native-host acceptance fixture. The ordinary gate-outcome invocation continues to run the existing Step 62 and Step 64 checks.

The fixture uses a separately authenticated TLS 1.3 controller process with a disposable certificate and strips PostgreSQL settings from it. Only synthetic samples reach the native core. The facial case uses the Step 62 trusted synthetic handoff fixture, with live camera identity, a real eligible encrypted template and a current candidate snapshot. The earlier recognition and liveness evidence covers the upstream image pipeline. The checks cover decision-only password access, automatic password and facial OPEN, manual OPEN/CLOSE/STOP, obstacles, certificate and controller substitution, expiry, stale permissions, private service privileges, replay after loss or restart, lock contention, audit failure, worker outage and independent release. The fixture reconciles durable starts and completions against the audit log and simulated event provenance. The existing exact database deadline checks remain in the gate command and outcome suites.

The serial Windows run passed on disposable PostgreSQL 17.12 with the existing migration prefix and checksum reruns. It observed seven protected starts, six protected results and six corresponding simulated events. A lost result from the competing start requests was never issued again to a restarted host. The audit failure and stopped worker returned generic denials, and a fresh command ran after recovery. The cluster stopped and its credentials and native build outputs were removed. Initial runs exposed a misbound result validator, unstable assumptions about transaction statistics and tests that spent too much of the command budget waiting on the source response. The final run validated the corrected code with the original deadlines.

## Step 86 bench-readiness acceptance

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration` passed from a temporary clean checkout on Windows with PowerShell 7.6.11, Visual Studio Build Tools 18.13 and disposable PostgreSQL 17.12. The console identified the checkout and software-only profile. The strict native build, synthetic fault matrix and TLS integration passed serially, including the injected worker outage and recovery. The harness removed its build directory and the test cluster removed its database and credentials. The clean checkout was removed after the run.

An invalid `-BuildToolsRoot` returned a failure before allocating a build directory. Initial successful test runs exposed a Windows trailing separator mismatch in the cleanup path guard. The fix normalized the path before comparing the resolved parent. Both earlier build directories were independently verified and removed, and the clean-checkout rerun confirmed automatic cleanup. [Operating instructions](../../firmware/README.md#step-86-software-bench)

`pwsh -NoProfile -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation -Smoke` passed dependency verification, the locked frontend build, the migration prefix through 0031 and an idempotent rerun on a fresh PostgreSQL 17.12 cluster. It served all four protected loopback interfaces and verified administrator sign-in. The startup ran after the controller bench and removed its disposable cluster and credentials. The hardware checklist retains all physical acceptance gates. [Commissioning checklist](../../docs/MiniatureGateCommissioning.md)

## Step 89 host controller diagnostics acceptance

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration` passed on disposable PostgreSQL 17.12. It ran the native controller, both host pin profiles, Step 88 sensor matrix and the authenticated Step 85 regression. Step 89 used the existing device identity HTTPS route and a private observation worker. It verified pending and recent replay denial, exact stale and future boundaries, tenant and device substitution, expired and revoked peers, the eight-event buffer, capped retries, probe backoff and expired backlog removal after an outage. An injected lost reply after commit reconciled to exactly one obstacle event marked `SIMULATED`. Access decision and gate command counts stayed unchanged. The initial harness attempt timed out during PostgreSQL setup. The isolated rerun passed and removed the cluster, credentials and build outputs. [Transport and limits](../../firmware/README.md#step-89-private-controller-diagnostics)

After the ESP32 boot and regression fixture changes at `0564263`, the focused Step 85 and 89 disposable integration passed again using `Invoke-TenantIdentityIntegration.ps1 -ThroughMigration 28 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateOutcomeOnly -SoftwareControllerExecutable <temporary-host-binary>`. The unchanged native fault matrix was reused without rerunning it. Mutual TLS isolation, revocation, replay, retry caps and recovery passed. The lost-reply fixture produced one simulated event and diagnostics created neither an access decision nor a command. The integration output had no matches for private keys, password assignments, credential-bearing PostgreSQL URLs or bearer-token patterns. The cluster and temporary host binary were removed. This run exercised the host transport and simulator.

## Steps 90–92 access control acceptance

Run the disposable harness from the repository root with `-ThroughMigration 31 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -AccessControlAcceptance 90`, the pinned vision Python and the pinned models configured as described in [vision setup](../vision/README.md).

**Step 90 — Identity verification.** Passed on PostgreSQL 17.12 with locally enrolled mutual TLS devices, the actual password and facial decision routes, procedural frames and disposable keys. Verified three committed decisions with the expected provenance, replay and substitution rejection, stale proof and handoff rejection, withdrawal followed by password fallback, retired device denial and response allowlists. The decision-only composition added zero commands and sessions. The initial test run used an untyped peer for a private-snapshot assertion. The corrected fixture used the existing verified-peer type and passed. The cluster was stopped and removed.

**Step 91 — Access permission verification.** Passed with `-AccessControlAcceptance 91`. Reconciled 16 decisions and protected audit receipts. Both methods agreed for no grant, direct only, both grants, remaining plan after direct revocation, final revocation, wrong zone and foreign tenant with the same zone identifier. An observed database advisory-lock wait proved that a password authorization saw the committed revocation. A subsequent facial authorization also denied. No command or session was created. The cluster was stopped and removed.

**Step 92 — Subscription validity verification.** Passed with `-AccessControlAcceptance 92`. Verified four exact term boundaries and 16 paired live decisions, including future, finite, contiguous, gap, indefinite, suspended and revoked states, plus independent direct access. Both simulated OPENs were created through the existing restricted routine using real TLS password proofs. The expiry projected to the term end and recorded EXPIRED. Revocation under the unbounded plan fixture recorded CANCELLED on acknowledgement revalidation. Both preserved terminal history and protected audit with zero movement starts and gate events. Initial simulator runs were sensitive to worker startup and connection latency in the short expiry window, and an initial audit check assumed eager cancellation. The corrected test holds an authenticated database connection before approaching the cutoff and checks the appropriate denial receipt. A separate retry encountered a local fixture provider startup failure and cleaned up its cluster.

**Final regression.** The same command with `-AccessControlAcceptance combined` passed all three checks on one fresh cluster through migration 0031, with separate synthetic tenants for each step. Step 90 reconciled three committed decisions. Step 91 reconciled 16 decisions and receipts and observed the permission lock wait. Step 92 checked four exact bounds, 16 live decisions across eight paired cases and two invalidated simulated OPENs without a movement receipt or event. A second fresh cluster with `-ThroughMigration 28 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateOutcomeOnly` passed the existing Step 64 gate outcome and Step 62.1 command compatibility checks. Both runs exited zero and removed their PostgreSQL 17.12 clusters and credentials.

## Steps 93–95 access control acceptance

Use the disposable migration 0031 profile from Steps 90–92 with the pinned vision environment and select `-AccessControlAcceptance 93`.

**Step 93 — Zone and schedule verification.** Passed on PostgreSQL 17.12 in 64.8 seconds. Six live decisions reconciled stored point, time zone and protected audit provenance. Both methods granted during the UTC window, denied the identical local-hours grant in Asia/Kathmandu, and denied an ungranted zone. Fixed-instant projections checked both time zones at the same UTC instant, 12 microsecond boundaries, overnight midnight, both repeated fall-back instants and the adjacent instants across the spring-forward jump. The existing all-day evidence carries forward. Zero commands or sessions were added. The initial full-day scan was cancelled after 200.6 seconds and replaced with adjacent transition checks. Both clusters were stopped and removed.

**Step 94 — Access decision engine.** `-AccessControlAcceptance 94` passed in 70.0 seconds on disposable PostgreSQL 17.12. Reconciled nine decisions and their protected receipts. Both authorization transactions were observed waiting behind a permission mutation and denied after revocation committed. Account suspension and point deactivation blocked both methods. After consent withdrawal, password fallback granted. Injected audit failures rolled back each decision, including password proof consumption. Injected worker-call outages returned generic failures. Fresh attempts granted after recovery. No commands or sessions were created. The cluster and credentials were removed.

**Step 95 — Access granted workflow.** `-AccessControlAcceptance 95` passed in 77.8 seconds. The password and synthetic face paths each recorded a grant, one controller-bound OPEN, one acknowledgement, one start, one completed outcome and one linked simulated event. The protected history routes matched command and event identifiers and timestamps. Retry checks added zero movement receipts or events. The deterministic deadline check rejected equality and the live expired command never started. The decision-only control added two grants and zero commands. Two earlier runs exited after 63.2 and 66.1 seconds. The test client needed the protected history helper for the command status filter and UTC query bounds. All clusters and credentials were removed.

**Final regressions.** The same migration 0031 harness passed with `-AccessControlAcceptance combined-93-95` in 143.3 seconds and with `-AccessControlAcceptance combined` for Steps 90–92 in 141.7 seconds. The existing migration 0028 `-GateOutcomeOnly` profile passed Step 62.1 and Step 64 in 91.6 seconds. Run these profiles serially on fresh disposable clusters. All three exited zero, removed the temporary clusters and credentials, and passed a scoped sensitive-pattern review of their output.

## Steps 96–98 access control acceptance

Build the existing frontend with `npm.cmd run build --prefix frontend`. Use the disposable migration 0031 profile and pinned vision environment from Steps 90–95, then select `-AccessControlAcceptance 96` or the corresponding step number.

**Step 96 — Access denied workflow.** The production bundle built and the focused Chrome run passed in 44.6 seconds on PostgreSQL 17.12. With a simulator controller enrolled and command creation enabled, both methods gave bounded browser feedback for evaluated denial and produced exactly two decisions and matching receipts. Authorized history reconciled both records and rejected a foreign tenant. A rejected substituted proof and an injected recognition outage returned generic browser feedback with zero additional decisions or receipts. The fixture found zero commands, acknowledgements, movement starts or events. The first run stopped after 56.7 seconds at Playwright response-body retrieval. The browser-side response clone then verified the actual response allowlists. Both disposable clusters and their credentials were removed.

**Step 97 — Automatic permission expiration.** The focused run passed in 86.1 seconds on PostgreSQL 17.12. Both methods granted before expiry and denied after it. Five fixed instants verified inclusive start and exclusive end. Password authorization waited on the tenant lock while a temporary grant expired and committed a denial. The expired permission retained its stored status and revision. A separate pending OPEN deadline matched the permission end, and protected history recorded EXPIRED with a denied acknowledgement and zero movement receipts or events. An independent active plan continued to authorize both methods after direct-grant expiry. A fresh corresponding OPEN retained the normal lifetime cap. The cluster and credentials were removed.

**Step 98 — Alternative authentication.** The focused Chrome and PostgreSQL 17.12 run passed in 89.3 seconds. Eight evaluated decisions matched protected receipts and history. When both methods were usable, each granted with permission and denied without it. After recognition failure, Chrome required an explicit new request and password submission. After consent withdrawal, a separate password attempt remained subject to the same permission checks. A verified subject revoked the password credential and the terminal rejected its still-fresh unconsumed proof and fresh password use with generic feedback. Browser requests matched deliberate actions exactly, browser storage stayed empty, and zero commands, sessions or gate events were added. The cluster and credentials were removed.

**Final regressions.** The migration 0031 harness passed `-AccessControlAcceptance combined-96-98` in 168.2 seconds and `-AccessControlAcceptance combined-93-95` in 151.9 seconds. The existing `-BrowserStep 78` profile through migration 0031 passed in 64.1 seconds. The three profiles ran serially, each exited zero and removed its disposable PostgreSQL 17.12 cluster and credentials. A scoped sensitive-pattern review of the outputs passed.

## Steps 99–100 manual control and access logging acceptance

Build the existing frontend with `npm.cmd run build --prefix frontend`. Use the disposable migration 0031 profile and pinned vision environment from Steps 96–98 with `-AccessControlAcceptance 99` for the manual workflow.

**Step 99 — Manual access control.** The build and focused Chrome/PostgreSQL 17.12 run passed. The database and browser checks took 42.2 seconds. A fresh MFA session issued OPEN, STOP and CLOSE through the existing console. OPEN reached acknowledgement without completion. STOP interrupted active opening and recorded one stopped outcome for each of the OPEN and STOP commands. CLOSE completed. Three successful manual queue, acknowledgement and start chains reconciled with three simulated history events. Double-submit and exact replay added no commands. Foreign scope, an ambiguous controller point, an invalid reason, stale MFA and a missing live capability were rejected. A separate pending OPEN expired without a successful acknowledgement or movement. No automatic access decisions were created. The disposable cluster and credentials were removed.

**Step 100 — Access attempt logging.** The same profile with `-AccessControlAcceptance 100` passed in 61.0 seconds. One password and one facial grant and denial yielded exactly four initial distinct decision and receipt pairs. Protected history matched each authoritative decision and recording instant, New York time zone, point, device, authentication method and subject. Microsecond half-open windows and method, result, point and subject filters selected the expected rows. Foreign-tenant and missing-capability reads were denied. The synthetic anonymized row kept its non-identifying history and its subject filter no longer matched. The exact response allowlist excluded authentication, biometric and audit material. Replaying both consumed attempts added zero decisions or receipts. An injected audit failure rolled back the facial decision, and a fresh attempt produced one additional correlated pair. No command, movement event or additional dashboard session was created. The disposable cluster and credentials were removed.

**Final regressions.** On fresh disposable PostgreSQL 17.12 clusters, the migration 0031 profile passed `-AccessControlAcceptance combined-99-100` in 78.3 seconds and `-AccessControlAcceptance combined-96-98` in 150.0 seconds. The existing `-BrowserStep 68` profile passed in 56.9 seconds. Windows logged connection resets during the browser regression. The browser and simulator assertions passed and the harness exited zero. All three runs removed the temporary clusters and credentials and passed a scoped sensitive-pattern review.

## Steps 101–105 gate, access control and notification acceptance

Run `Invoke-TenantIdentityIntegration.ps1` with PostgreSQL 17.12, the pinned activation Python and model paths, `-AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -ThroughMigration 31 -GateHistoryOnly` and `-AccessControlAcceptance` set to the step number. The existing host and dual-target QEMU safety evidence for Steps 84 and 87–89 carries forward.

**Step 101 — Gate simulation.** Focused run passed in 39.5 seconds. Verified simulated OPEN, passage-driven closure, unknown or obstructed feedback, obstacle interruption and STOP during active movement. A simulated service fault stopped remote acceptance while emergency release remained local. After recovery, an expired OPEN and a replay produced zero starts, a fresh OPEN completed once, and a repeated emergency observation created one event. Protected commands and events matched their start and completion receipts. No access decisions came from diagnostics. The disposable cluster and credentials were removed.

**Step 102 — Access control testing.** The corrected fixture passed in 73.1 seconds on disposable PostgreSQL 17.12. Permission suspension won an observed tenant-lock wait against acknowledgement. Its cancelled OPEN generated zero starts or events. Two access decisions and commands reconciled with one fresh password OPEN event. A second authenticated tenant saw zero records. The cluster and credentials were removed. Earlier fixture runs failed on peer setup and a synthetic facial handoff. The representative cancellation check uses the password route, and both methods retain their separate verified evidence.

**Step 103 — Notification service architecture.** Focused run passed in 52.4 seconds on disposable PostgreSQL 17.12. Four preference combinations produced 1, 1, 2 and 0 jobs in order. Rolled-back sources yielded zero jobs and repeated scans added zero duplicates. Two workers competed for one job. Foreign claims, destination decryption and receipts failed. Disabled routing, changed contact details and opt-out suppressed affected sends. An uncertain handoff was reconciled without a resend. A provider outage left one live access authorization and one simulated OPEN intact. Step 76 supplies prior lease expiry, event mapping and bounded one- and five-minute retry evidence. The cluster and credentials were removed.

**Step 104 — Email provider integration.** Focused run passed in 35.6 seconds on disposable PostgreSQL 17.12. A non-relaying loopback sink verified the exact sender and recipient, safe header and body allowlists, one accepted handoff and a stable Message-ID across a safe 451 retry. A 550 refusal stopped retries and a lost reply after DATA produced an uncertain outcome without a duplicate send. Changing a verified email cancelled only the affected delivery while WhatsApp succeeded. Email opt-out stopped further handoff. The cluster and credentials were removed.

**Step 105 — WhatsApp Business API integration.** Focused run passed in 37.6 seconds on disposable PostgreSQL 17.12. The loopback sink verified the fixed sender and API version, normalized synthetic recipient, event template, language and opaque correlation. Rate limiting stopped at three attempts with one- and five-minute backoff. Permanent rejection, malformed success and a lost reply caused zero repeat handoffs. Only the correctly scoped signed receipt changed the correct job, with duplicate and reordered events handled without status regression. WhatsApp opt-out suppressed that channel while independent email delivery succeeded. The cluster and credentials were removed.

**Final regressions.** The initial combined run stopped after 141.5 seconds at Step 104. Independent fixtures reused synthetic WhatsApp message IDs on a shared route. The fixture now emits distinct IDs per tenant. The corrected `-AccessControlAcceptance combined-101-105` passed in 147.8 seconds. The same migration 0031 harness passed `-AccessControlAcceptance combined-99-100` in 91.3 seconds, `-AccessControlAcceptance 95` in 71.3 seconds and `-BrowserStep 76` in 50.3 seconds. Windows logged connection resets during the Chrome run. Its assertions and the suite passed. Each serial run used a new disposable PostgreSQL 17.12 cluster and removed it and its credentials. Provider traffic went to non-relaying loopback fixtures. Production provider assurance and physical safety validation remain pending.

## Steps 106–110 notification lifecycle and content acceptance

Run the disposable PostgreSQL 17.12 integration harness with `-AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly`, the pinned activation Python, the stated migration prefix and `-AccessControlAcceptance` set to the step. Use synthetic fixtures and loopback delivery.

**Step 106 — Notification consent and preferences.** Passed in 63.9 seconds through migration 0031. Protected HTTPS verified both contacts and rejected wrong subject, channel, stale revision and replay. One audited opt-out cancelled pending email before handoff while WhatsApp delivered. Reverification plus explicit re-opt-in delivered once to the new address. The old job remained cancelled. Another tenant saw no history and capability removal denied reads. Step 75 supplies prior expiry, concurrency and rollback evidence.

**Step 107 — Email only, WhatsApp only or both.** Passed in 46.5 seconds through migration 0031. A temporary SMTP refusal and WhatsApp 429 each left the other channel successful. Only the failed channel retried. Two tenants used distinct routes and exact synthetic destinations. A disabled route cancelled its queued job with zero fallback. Reused Step 103 evidence for 1 email, 1 WhatsApp, 2 channel jobs and 0 jobs respectively and for outage independence.

**Step 108 — Subscription expiration reminders.** Passed in 44.2 seconds. Verified eight exact clock boundaries, distinct tenant leads including limits 1 and 168, default 24, invalid settings, indefinite terms, bounded catch-up, legacy identity and one handoff after reconfiguration and restart. Renewal audit rollback, contiguous supersession, a renewal gap, suspension and revocation passed. Migration rerun had no pending files. The existing 23-table and privilege boundaries remain in place.

**Step 109 — Security alerts.** Passed in 43.1 seconds after a 31.9-second fixture run that lacked its history login binding. Persisted synthetic suspicious access, failed-liveness denial and gate fault each yielded one safe notification for the opted-in authorized recipient. Ordinary denials, a rolled-back event, foreign and unprivileged recipients yielded zero alert jobs. Repeated polls added zero jobs. Capability removal after claim cancelled the next alert before handoff. Prior Step 76 and Steps 103–105 bounded delivery evidence carries forward. Capture failures that end before durable authorization have no alert source in the current isolated recognition path. This checkpoint verifies mapping from already persisted evidence.

**Step 110 — Notification templates.** Passed in 34.1 seconds on migration 0032. Verified 32 event/channel/locale entries, default English and unsupported-locale fallback, exact French SMTP and WhatsApp reminder parameters, a fixed localized gate-fault alert and a byte-identical safe SMTP retry after worker reconstruction. Missing, unexpected, malformed and control-bearing values caused zero provider calls. Authorized history and receipts retained safe projections. The delivery worker uses trusted per-tenant locale configuration. External language/template approval and provider assurance remain pending.

**Final regressions.** The migration 0032 profile passed `-AccessControlAcceptance combined-106-110` in 135.6 seconds, `-AccessControlAcceptance combined-103-105` in 88.1 seconds and `-BrowserStep 76` in 44.0 seconds. The disposable integrated demo with `-LocalDemo -DemoVerify` passed in 84.7 seconds using the existing browser bundle. These serial suites used fresh PostgreSQL 17.12 clusters and loopback fixtures. The Chrome demo logged Windows loopback connection resets. Browser assertions and persisted reconciliation passed. Each cluster stopped and its directory and credentials were removed.

## Steps 111–115 notification and frontend acceptance

Use the disposable migration 0032 PostgreSQL 17.12 profile with the pinned activation Python and `-AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly`. Select database and browser checks with `-AccessControlAcceptance` as documented below.

**Step 111 — Background delivery and retries.** The focused migration 0032 run passed in 84.2 seconds. The test killed real notification pollers after durable claim and after provider acceptance. Observed the full 30-second lease boundary in the first case. The recovery poller sent once, rejected stale claims and delivered an independent tenant job during the lease wait. The second case used a controlled lease cutoff, classified the handoff as uncertain and reconciled one signed receipt with no resend. The actual worker respected both retry schedules and stopped at three attempts. Earlier attempts uncovered a Windows shared-event cleanup hang and a fixture retry observation race. Both disposable runs cleaned up.

**Step 112 — Notification delivery history.** Passed in 44.1 seconds on the migration 0032 profile. The protected API returned 50 plus one filtered rows despite a new intervening record. A fresh read saw the new record. Foreign, actor, filter and session cursor substitutions, expired sessions, stale MFA and revoked capability were denied. Chrome matched API rows and all displayed timestamps for sent, delivered, failed and cancelled records, with an exact ten-field allowlist. Successful reads wrote protected receipts and an injected audit failure released no page or cursor.

**Step 113 — Notification testing.** The focused Chrome run passed in 104.9 seconds. During a loopback WhatsApp 429 outage, one facial grant completed a simulated OPEN. A protected subject opt-out cancelled the retry, and the provider recovered without a resend. Two access grants, one simulated OPEN, three jobs and two email acceptance receipts reconciled with the browser. The first 90.6-second run read gate history before the async outcome appeared. The browser now refreshes the authorized report within a bounded window. See the [notification evidence matrix](../../docs/NotificationEvidence.md) for FR32.1–FR32.6, NFR12 and remaining release gates.

**Step 114 — UI/UX design.** Passed the 64.0-second Chrome baseline review. Each of 1440 and 390 px covered 21 workspace and subview checks, with no page-level horizontal overflow. Contrast samples were 15.58:1, 6.60:1 and 6.86:1. Keyboard navigation and focus visibility passed representative checks. Destination-heading focus and audit navigation are documented follow-ups. The unified screen map, layouts, accessible component and state specifications preserve security and simulation boundaries. Step 12 remains a postponed historical record without a second completion count.

**Step 115 — Initialize React project.** Reused the existing four-entry React 19.3.1, TypeScript 5.9.3 and Vite 8.4.6 workspace. Node.js 22.20.0 and npm 10.9.3 ran two fresh offline `npm ci` installs and production builds from clean archives. Both emitted `index.html`, `subject.html`, `notifications.html` and `terminal.html`; the SHA-256 manifests for all ten output files matched. The repository's tracked frontend files were unchanged by the clean installs. A single Chromium test loaded each existing HTTPS origin, checked the correct document title and rendered main landmark, and confirmed no token or private data in initial browser storage. Anonymous admin, subject, notification and terminal requests were denied. A foreign tenant was denied on the administrator API, and the administrator bearer was rejected by each independent subject, notification and device authority. The administrator refresh cookie remained HttpOnly, and the access token was absent from local and session storage. The isolated runner used disposable PostgreSQL 17.12 and synthetic fixtures, then stopped and removed the cluster and credentials.

Focused Step 115 command (set `FACEACCESS_VISION_MODELS` to the pinned local Step 57 model directory and use the pinned Python from `tests/vision/README.md`):

```powershell
$env:FACEACCESS_VISION_MODELS = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\models\48b10fa505aeb51fbd127fc60a5c660040e823b7'
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 `
  -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 32 `
  -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly `
  -GateHistoryOnly -BrowserStep 115 -ActivationPython $visionPython
```

The consolidated package selector is `-AccessControlAcceptance combined-111-115` with the same migration profile. The serial combined run passed all five checkpoints: worker crash and recovery, notification-history/API parity, outage and browser reconciliation, 1440/390-pixel design review, and the four-entry HTTPS foundation smoke. PostgreSQL 17.12 stopped and the disposable cluster and credentials were removed. Windows loopback connection-reset diagnostics occurred during the notification scenario; its browser assertions and database reconciliation passed. Step 115's first focused attempts exposed harness setup and fixture assumptions (the sandboxed `pg_ctl` token restriction, missing model-path environment, an incorrect entry selector and incomplete request fixture). The runner was corrected and the focused and combined acceptance both passed; no application defect was found. Clean build reproduction commands and pinned versions are documented in [`frontend/README.md`](../../frontend/README.md). The five steps remain pending final management approval.

### Step 116 — Frontend architecture

TypeScript/Vite and -BrowserStep 69 passed (55.4 s, synthetic Chrome and disposable PostgreSQL 17.12 through 0032), including Cancel and Escape, People focus and protected mutations. An initial 102.0 s layout attempt timed out locating the demo reviewer. Moved dismissal checks to the editable People fixture. Repeat the affected layout check with Step 119.

### Step 117 — Connect frontend to backend

Extended -BrowserStep 115 passed in 81.9 s on disposable 17.12. Valid application headers isolated anonymous, foreign administrator and cross-service denials. Own, exchanged and tenant-injected subject and notification requests returned 200/403/422. Session storage stayed empty on both. Reused Step 116's People run for redaction and single submission after lost reply and prior Steps 74 and 77 for sensitive flows.

### Step 118 — Login interface

TypeScript/Vite and -BrowserStep 66 passed in 44.4 s. Chrome checked keyboard order, accessibility tree, invalid IDs and codes, generic denial, real MFA login, concurrent rotation, logout fencing, revoked access, storage and cookie flags. Missing session and interrupted refresh each ended signed out after one request. Reused Step 44 expiry evidence. No human screen-reader assessment.

### Step 119 — Administrator dashboard

TypeScript/Vite build and disposable PostgreSQL 17.12 Chrome runs passed. -BrowserStep 67 (69.9 s) covered protected results, scoped filters, denied direct reads, stale MFA, independent audit/access visibility and failure feedback. -AccessControlAcceptance 114 (76.6 s) checked 22 views at each of 1440 and 390 px across four entries, no page overflow, heading focus, keyboard and sampled contrast 15.58, 6.60, 6.86. Step 69 covers uncertain writes. Updated 70–73 negative selectors for the combined run.

### Step 120 — Receptionist dashboard

-BrowserStep 120 passed (55.1 s, Chrome and disposable PostgreSQL 17.12). Verified the exact role grant, authorized report reads before a synthetic role change, then 403 for stale-token local and foreign reports, statistics, People, roles, facilities, devices and manual OPEN. Fresh login denied with cleared credentials, no refresh cookie, no navigation or overflow at 390 and 1440 px, no additional session or command. Only the denial path was available.

### Steps 116–120 combined verification

The final TypeScript/Vite build and serial Chrome regression passed in 294.7 s on disposable PostgreSQL 17.12 through migration 0032. Use `npm.cmd --prefix frontend run build` and the isolated Invoke-TenantIdentityIntegration.ps1 profile with `-ThroughMigration 32 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 120 -BrowserRegressions` and the documented vision interpreter and model directory. Ran 120, 66, 67, 69, 70, 71, 72, 73 and 115 in order. Verified receptionist denial, session coordination, audit and access separation, People confirmations, management navigation, missing capabilities with direct HTTP 403 responses, scoped mutations, and four-entry origin and storage boundaries. Reused the 114 layout walk on the same application code. The temporary cluster and credentials were removed.

The receptionist test uses a disposable role change on an activated fixture. It checks denial of an old administrator token and new login. Positive receptionist tests require an approved session contract.

### Step 120 — Receptionist dashboard isolated verification

TypeScript/Vite and disposable PostgreSQL 17.12 through 0033 with -BrowserStep 120 passed (43.1 s final expanded run). Verified execute grants, restricted reads, admin denial, role lookalike, purpose and tenant isolation, MFA replay, 50+1 paging and cursor scope, 390/1440 px, logout, observed lock waits across reassignment and expiry, completed read then revocation, grant restoration, credential revocation, outage and rollback. No refresh, new gate command or admin identity. Earlier runs corrected a fixture timestamp, replay ordering, validator execution grant and catalog query. Migration rerun preserved history. Setup and subject control are synthetic only.

### Step 121 — Organization and location management isolated verification

-BrowserStep 121 passed in 37.6 s. Switched two activated synthetic tenants with identically named sites in Chrome at 390/1440 px. The old HTTPS response released after sign-in did not overwrite the second site. Foreign update denied, one create/update/deactivate receipt each, inactive tenant denied. Step 70 covers invalid and schedule-blocked zones, paging, missing capability and preserved history. Replaced a failed test-client certificate request with delayed browser response consumption and redacted the disposable error log.

### Step 122 — User management interface isolated verification

-BrowserStep 122 passed (46.5 s). Extended Step 69 covered page reset, creation, search, editing, stale and foreign denials, role protection, channel encryption, suspension and inactive filter, reactivation, cancellation, confirmed soft deletion and absence from active results. Checked 390/1440 px, preserved history and exact receipts including one reconciled lost write. Without manage_roles, creation and assignment were hidden and direct requests returned 403 with no successful write receipt.

### Step 123 — Facial registration interface isolated verification

Build and -BrowserStep 123 passed (52.8 s) after correcting checkpoint wiring. Chrome verified explicit consent, replay/impersonation denial, status announcement, 390/1440 px DOM and storage checks, capture and provider failures, removal and replacement with a distinct ID. Five attempts, two encrypted templates, exact receipts, no retry after reply loss, zero remaining after withdrawal. Synthetic secrets absent from checked logs and receipts. Password and safety commands preserved. Reused Steps 58 and 98 for expiry, races and actual fallback. Windows reported connection-reset callbacks during browser closure. Assertions and cleanup passed.

### Step 124 — Zone and access point management isolated verification

Build and -BrowserStep 124 passed (37.1 s). Extended Step 70 with similar sibling hierarchies at 390/1440 px. Matched parent IDs and six create, four edit and three deactivate receipts. Verified filter reset, denied reparenting, foreign/inactive parent and stale writes, inherited inactivity after reload, active sibling and scoped simulated OPEN cancellation. Sibling OPEN, CLOSE, STOP, egress and access history preserved. Reuse Steps 48, 54 and 102 for unchanged entry denial and Steps 70/121 for missing capability and location paging.

### Step 125 — Subscription management isolated verification

-BrowserStep 125 passed in 53.3 s, then build and corrected run passed in 60.4 s on disposable 17.12. Verified zero unauthorized selector requests, direct 403s without plan or term authority, 390/1440 px, prices, overlap denial, exact adjacent renewal and explicit indefinite closure, suspension, revocation, stale revision and retirement. One lost renewal produced one successor and one reconciliation read path. Four retained terms and exact receipts. Verified database projection at start/end and one microsecond before each with unchanged stored status and revision. Reused Step 92 for decision races.

### Steps 120–125 — Combined browser regression

Use the disposable Windows setup with the pinned synthetic vision environment and local Chrome. From the repository root run the following in PowerShell.

```powershell
$visionPython = Join-Path $env:LOCALAPPDATA 'FaceAccess/vision/cpython311-win64/Scripts/python.exe'
$env:FACEACCESS_VISION_MODELS = Join-Path $env:LOCALAPPDATA 'FaceAccess/vision/models/48b10fa505aeb51fbd127fc60a5c660040e823b7'
npm.cmd --prefix frontend run build
if ($LASTEXITCODE) { throw 'Frontend build failed.' }
pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 `
    -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ThroughMigration 34 `
    -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly `
    -GateHistoryOnly -BrowserStep 125 -BrowserRegressions -ActivationPython $visionPython
```

The eight serial profiles cover shared browser authentication (66), reports and audit navigation (67 including 119), the separately enabled operator correction (120) and the five workspaces (121–125). Each focused profile can also run alone by omitting `-BrowserRegressions` and choosing its `-BrowserStep`. The original evidence used 0033. Use 0034 for current profiles that exercise the profile editor. Earlier Step 120 evidence through 0032 covered denial only. A failed fixture or interrupted run needs a fresh disposable cluster. Do not reuse an expired session, extend timeouts to defeat expiry checks or publish raw logs.

**2026-12-27** — The first combined run reached Step 122 fixture creation and failed on an HTTPS read timeout across a roughly four-hour wall-clock gap (14,510.0 s reported). Cleanup succeeded. A fresh build and all eight profiles passed on disposable PostgreSQL 17.12 in 227.1 s with the original timeouts. This run includes the earlier operator checks. The supplemental operator tests are recorded separately below. No physical hardware or existing database was used.

Supplemental `-BrowserStep 120` passed in 43.6 s with the same build. Advanced Chrome's clock by five minutes on a second operator to verify visible history is cleared with no admin call or cookie. The database expiry check uses a separate observed tenant-lock wait. A password proof consumed in the wrong MFA flow failed again on replay in the correct flow. Replacing the enrolled credential with a new ID for the same password denied both a pending attempt and fresh sign-in. The expanded fixture reconciled seven session issuances and nine successful read receipts. Both negative checks added zero issuances.

### Step 121 — Organization profile and platform preflight

Build passed. Corrected harness sequencing to run 0033 before 0034. -ThroughMigration 34 -BrowserStep 121 passed in 29.1 s with Chrome, two synthetic tenants, stale edit, lifecycle field, foreign scope and absent suspension route checks, one profile update receipt and unchanged migration history on rerun. platform_approval_test.py passed for three action pairs, self-review, key, purpose, revision, UUID, expiry and scope rejection. No platform writes.

### Step 126 — Permission management

Build passed. Initial browser selector fixture timed out because 0010 requires manage_users for sign-in. Corrected to require 403 and no user request. Disposable PostgreSQL 17.12 through 0034 and -BrowserStep 126 passed (79.7 s). Zero requests to unauthorized selectors. Verified direct all-day grant edited to finite overnight, permanent daytime plan grant, XOR, partial/equal schedules, revision, suspension, revocations, filtered history, exact receipts and permission denial. Reused 50 for foreign zones, 91/97 for additive authorization and natural expiry, 93 for schedule boundaries.

### Step 127 — Access history interface

-BrowserStep 127 passed in 33.6 s with 51 tied decisions in database order, 50+1 paging, anonymized display, exact half-open window, combined filters, reset, empty result, changed cursor/tenant/filter denial and four receipts. Step 55 -HistoryAcceptance passed in 67.6 s including permissions, rollback and recovery. Reuse Step 120 for the four-field operator projection and 24 h limit. Corrected missing denial reason in fixture. After Windows paging exhaustion deferred vision imports to their fixtures and reran serially with one OpenBLAS thread. Wall interval includes the interruption between 19:23 and 19:35.

### Step 128 — Statistics dashboard

Build and -BrowserStep 128 passed (42.9 s and expanded 64.6 s). Compared each label and table row with 31 daily values, grouped totals and Other when present. Mixed and empty periods, UTC and New York on the March DST date, 390/1440 px, 32-day denial, injected 403/503 clearing and recovery, zero unauthorized automatic requests and direct missing-capability denial. Reuse Step 56 for DST and breakdown edge cases.

### Step 129 — Notification preferences

-BrowserStep 129 passed in 52.0 s on the final chart build. Chrome compared neither, email, both, WhatsApp and neither after reload against both stored flags and revisions 0–2 for subscription expiry. All other event rows stayed unchanged. Verified no persistent browser state, pre-verification denial, wrong subject/channel, challenge replay, stale edits, simulated audit rollback, one concurrent revision winner, cancellation of 51 pending jobs, rejection after email replacement and preserved WhatsApp verification. Prior 106–107 and 113 evidence covers expiry, tenant isolation and handoff suppression. Synthetic inbox only.

### Step 130 — Live access terminal

-BrowserStep 130 passed in 71.1 s. Observed denial 1634 ms, grant 1429 ms and timeout 5031 ms in Chrome. Double click sent one request, lost committed reply showed unknown, no automatic fallback, four reconciled decision-only records and zero new commands or sessions. Inconclusive challenge, cancellation, timeout, replay, revoked camera and explicit password after withdrawal covered. -LocalDemo -DemoVerify through 0034 passed in 94.7 s on the built frontend. One timely simulated OPEN acknowledgement and start, two bound commands and simulated outcomes, two grants and four notification records reconciled. Windows logged connection reset callbacks during disconnects. Both clusters cleaned up.

### Steps 126–130 and the separate profile correction

Use the Windows setup and flags in [combined browser regression](#steps-120125--combined-browser-regression) with migration 0034 and one OpenBLAS thread. For focused runs omit -BrowserRegressions and select -BrowserStep 121, 126, 127, 128, 129 or 130. Run serially. The focused shared regression uses -BrowserStep 128 -BrowserRegressions (121, 127, 128, 67, 120). The synthetic simulator integration substitutes -LocalDemo -DemoVerify for the browser flags. Real camera and hardware profiles are excluded. The profile test intentionally injects SQLSTATE P0001 on receipt insertion and verifies a 503 followed by success at the same revision. The standalone platform preflight uses the isolated Python environment and tests/database/platform_approval_test.py with the repository root on the import path.

Combined 121, 127, 128, 67 and 120 passed on the final frontend build through 0034 (181.9 s). Preserved denial of administrator operations for receptionists and live permission checks. The fixture database, credentials and listeners were disposable.

### Step 121 — Disposable lifecycle barrier, partial

Through migration 34, -BrowserStep 121 passed on disposable PG 17.12 and HTTPS (78.8 s). Fixed pending STOP cancellation and missing simulator fixture login. Verified STOP guard and acknowledgement, local egress, OPEN cancellation, session revocation, duplicate and stale admission denial, sibling send, missing handle timeout within 15 s + 0.5 s tolerance, cluster restart, killed child after sink acceptance, quarantine, one signed receipt, audit rollback, forced termination after 10 s, restoration and irreversible soft deletion. Seven lifecycle receipts. Profile/browser regression passed and cluster removed. No external send.

### Step 131 — Manual gate control interface

Built frontend and ran -ThroughMigration 34 -BrowserStep 131 with the focused browser flags on disposable PG 17.12. Passed (66.4 s). Missing manual authority hidden and POST denied, stale MFA, point and reason rejection, cancellation, double click, loss before and after commit, keyboard reconfirmation and delayed history. Four distinct queued receipts, three acknowledgements, starts and simulated outcomes (OPEN/CLOSE/STOP), no expired start. Replaced an untrusted test-only route.fetch with controlled late empty history. Windows logged connection resets on aborted requests. Cluster removed.

### Step 132 — Responsive design

Frontend build and focused -BrowserStep 132 through 34 on disposable PG 17.12. Corrected obsolete tab order, then passed (77.8 s). Four HTTPS entries, 23 views per width at 320, 390, 768, 1440 and 720×450 (200% reflow equivalent). No document or control bounds failures. People also passed CSS zoom 200%. Heading focus, Tab, keyboard sign-out and live-region presence passed. Text contrast samples 15.58, 6.60, 6.86 to one. Sampled focus and border contrast exceeded 3 to one. Cluster removed.

### Step 133 — Frontend testing

Checked all 38 matrix commit references. Ran npm.cmd --prefix frontend run build then Invoke-TenantIdentityIntegration.ps1 with -ThroughMigration 34 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 133 -BrowserRegressions and the isolated vision interpreter. Serial combined pass in 282.6 s including build. Profiles 133/66, 120, 123, 128, 131 and 132 covered authentication, operator denial and recovery, private synthetic enrollment, chart, simulator and 116 layout observations. No unexpected mutation, secret retention or tenant leak observed. Expected audit injections and Windows connection resets during aborts. Disposable PG 17.12 stopped and credentials removed.

### Step 137 — Secure device authentication

`controller_tls.py` supplies the same host-only client context to the device and controller suites. Time health is injected. The controller uses no database credentials. Step 138 exercises the command boundary. Hardware key replacement, loss response and trusted boot still require separate qualification.

Windows `Invoke-TenantIdentityIntegration.ps1 -ThroughMigration 17 -AdministratorLoginOnly -RoleAdministrationOnly -DeviceManagementOnly -DeviceManagementAcceptance` passed on disposable PostgreSQL 17.12 (08:02:49–08:03:31 log). Steps 51.1/51.2 and 137 cover expiry across a lock wait, competing redemptions, client certificate failures, retained connection revocation, wrong server trust/name/key, missing clock or key, fingerprint substitution, inactive point, recovery and retired reconnect. One consumption receipt and zero commands for the boot fixture. Cluster and temporary credentials removed.

### Step 138 — Backend–ESP32 communication

The TLS certificate and live enrollment bind the point on the server. A private fixture advances only the receipt check to its deadline or drops a committed response. Neither option crosses HTTPS. Only identical finish IDs and result reconcile. Keep existing decision-only and default-off behavior. No cross-clock protocol, persistent board replay store or physical disconnect claim.

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration` passed in 67.48 s on Windows with disposable PostgreSQL 17.12, TLS 1.3 and native C17. Password and synthetic face OPEN, manual OPEN/CLOSE/STOP, pre-ack outage, lost acknowledgement, restart after uncertain start, lost finish, recovery and retirement passed. Disconnect, three identity/operation substitutions and exact-deadline delivery each inhibited motion. Reconciled 12 protected starts, 11 results including five simulated faults, one unresolved start and no replayed motion. STOP worked with eight queued diagnostics. Three-attempt and five-second bounds held. Temporary outputs and cluster removed.

### Step 143 — Connection failure handling

The fixture closes the TLS client and explicitly supplies link state to the native host. Process restart closes private IPC, waits for exit and spawns a new controller. Only the known discarded staged command is reported as a fault. Never infer movement from an uncertain start. Reuse Step 97 eligibility clipping alongside the exact projected deadline test and two-second expiry across reconnect. No cross-clock claim.

`pwsh -NoProfile -File ./Test-FaceAccessBench.ps1 -Integration` passed in 86.42 s, Windows MSVC x64 C17, disposable PostgreSQL 17.12 through 0028 and TLS 1.3. Verified 16 protected starts and 15 simulated results. One deliberately lost start remains unresolved. Per-command acknowledgement/start/result counts were 0/0/0 before acknowledgement, 1/0/0 after acknowledgement, 1/1/0 after lost start and 1/1/1 after reconciled finish. Restart discarded a staged receipt. Wrong point, foreign tenant, altered result, retired reconnect and expired command denied. Diagnostic limits remained eight observations, three attempts and five seconds. Outputs, database and temporary credentials removed.

### Step 146 — Unit testing

No inference or external calls. Malformed variables prevent custody, unavailable custody prevents sends, and skipped preparations still consume bounded claims.

Windows Python 3.11 unittest with tests/vision and tests/database on the import path, `test_face_matching.MatchingTests.test_candidate_order_and_invalid_positions test_delivery_limits`. Three methods passed, 37 deterministic cases. Six permutations each for unique best, subject tie and template tie plus three invalid placements. Six batch and ten handoff cases include adjacent times at ten seconds. The initial invalid-date fixture used variable-free English. Corrected to French and reran both channels successfully.

### Step 147 — Integration testing

Use `Invoke-TenantIdentityIntegration.ps1 -ThroughMigration 34 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -LocalDemo -DemoVerify` with the existing -PostgresBin, -ActivationPython and FACEACCESS_VISION_MODELS setup. Test profile 147 uses a disposable trigger and non-secret synchronization marker. No production behavior changed.

Built frontend and ran the local demo verification profile with `FACEACCESS_TEST_PROFILE=147` through migration 0034 on disposable PostgreSQL 17.12 and Chromium (105.90 s). One injected queue audit failure, zero committed access, command, event or notification after scan. A fresh face attempt gave one grant, one acknowledged OPEN and start, zero outcomes and one local email after two rescans. Browser 503 cleared data and explicit reload matched persisted history. Windows reported loopback connection resets during browser closure. Assertions and database cleanup passed.

### Step 148 — End-to-end testing

The independent notification HTTPS fixture verifies email only. Browser MFA, subject enrollment and terminal flows run with live database clocks. Test markers carry no sensitive content. The final history check compares exact record identifiers, command, outcome and delivery status. Retain Step 58 authenticated envelope and Step 113 notification browser evidence.

Step 147 demo command with `FACEACCESS_TEST_PROFILE=148`, Chromium and disposable PostgreSQL 17.12, passed in 89.16 s. Earlier attempts hit source admission 429s, an incorrect ACTIVE versus CURRENT assertion and a missed opening in the polling report. Separated bursts using the existing test admission clock, checked stored ACTIVE and derived CURRENT separately, and synchronized on the persisted OPEN and sink before suspension. No security deadlines changed. One 540-byte template, one finite plan-only permission, FACE grant, suspension, PASSWORD denial, withdrawal and template removal, direct grant and explicit PASSWORD grant. Three decisions, one simulated OPEN and two email jobs matched browser histories. Zero WhatsApp calls.

### Step 149 — Multi-organization isolation testing

The single-connection history pool observes PID, transaction-local settings and committed receipts. The same local dispatcher and callback service serve both tenants. Chromium holds real People and paginated access responses through sign-out, then checks the second tenant and denied location creation. Reuse unchanged Step 90 `14ab7e3` peer and point substitutions, Step 137 `2a5cc83` TLS enrollment and Step 143 `23d78e5` wrong-point, foreign-controller and retirement controls.

Local demo verification profile `149` on disposable PostgreSQL 17.12 through 0034. Both directions exercised equal names, separate valid sessions, 51 records each and 50+1 pagination. One pooled PID, seven transactions including rollback and absent context, exactly four and three successful history receipts. Foreign session, mutation, cursor, envelope and consent substitutions denied. Two local deliveries, six invalid signed-route combinations rejected, one accepted callback and one duplicate per tenant. Initial invalid mutation fixture lacked request ID (422). Added the ID and verified authorization denial (403). Browser initially expected the UI projection instead of raw users. Corrected and used visible visitors after the protected Administrator was correctly excluded. Ran `149-browser` in 32.02 s. Both held responses discarded, zero previous-tenant rows or cursor, restricted mutation denied with no persisted site. Final combined run will repeat the complete profile.

### Step 150 — Authentication security testing

Use existing clocks only at proof and signed-token boundaries. The race uses real PostgreSQL time and a fresh TOTP period. Reuse `b3e9ebb` for durable proof and factor expiry during waits, throttling and log canaries, `3e0b6cd` for live operator expiry and restricted grants, `95336fd` and `8923edc` for wrong service, URL and storage checks. Reuse `f0cedab` revoked terminal proof and explicit fallback, `2a5cc83` and `23d78e5` for verified peer, revoked reconnect and movement denial. No recovery, identity or authority changes.

Local demo verification profile `150` passed on disposable PostgreSQL 17.12 through 0034 in 48.98 s. Separate authenticated connections observed advisory blocking by the first PID in both orders. Logout first yielded zero rotations, refresh first yielded one. All original and successor bearers and refresh generations denied after logout. Each control family remained valid. Per tenant two protected login receipts, one revocation, zero or one refresh, empty session metadata. Nine cutoff cases at −1 ms, equality and +1 ms for the 30 s private proof and both 300 s JWT audiences. Both 301 s issuance attempts rejected. Live operator history succeeded without refresh authority. Cross-audience probes, management access and code replay denied, no new session or success receipt.

### Steps 146–150 — Final affected regression

Run the Step 146 selection, then run the Step 147 PowerShell command once per `FACEACCESS_TEST_PROFILE` value in order (147, 148, 149, 150), with a built frontend and one CPU thread for OpenBLAS and OpenMP. Each invocation creates a separate temporary database. The 149-browser profile is a diagnostic subset. The combined regression uses the full 149 profile. No new application endpoints, database migrations, permissions or production dependencies.

Serial Windows regression on `0088fda` passed. Three unit methods (37 cases, 0.017 s). Four disposable PostgreSQL 17.12 runs through migration 0034 passed and removed their clusters and temporary credentials.

| Profile | Seconds | Observed |
|---|---:|---|
| 147 | 94.00 | Empty rollback, one uncertain start, no invented outcome, one email and explicit browser recovery |
| 148 | 85.33 | Three decisions, one simulated opening and two local grant emails matched protected history |
| 149 | 66.38 | Paired database, API, custody, delivery and delayed Chromium responses passed together |
| 150 | 49.83 | Both committed race orders, unaffected control families, nine deadline cases and replay checks passed |

Windows logged loopback connection resets on browser shutdown. All four harness exits were zero. The package diff passed whitespace and credential-pattern checks. No changes to production code. Earlier controls cited at each step remain prior evidence. Total elapsed from 09:00:55 to 09:34:17 Beirut time through regression review was 33 min 22 s, including fixture corrections and reruns.

### Step 151 — API security testing

Administrator HistoryQuery uses history_reader/admin_access_history. SubjectGrant resolves independent evidence via bio_evidence and applies consent via bio_consent/apply_biometric_consent. DeviceIdentityRequest uses the mTLS device_identity/verify_device path. Each accepted limit −1 and limit, rejected +1 fixed and streamed before dispatch, and rejected three invalid bodies. People prefixes with %, _, apostrophe and dot matched exactly one user each. Reused Step 47 `71f0e63` and the Step 149–150 controls. Fixed routine identifiers and bound values remain unchanged.

Ran the Step 147 disposable harness (PostgreSQL 17.12 through 0034) with FACEACCESS_TEST_PROFILE=151 in 38.40 s. Passed 21 HTTPS cases across three routes, four literal prefixes, replay and operator denial with one profile receipt, history outage and recovery, exact routine grants and no direct rights for five service identities. Confirmed 23 forced-RLS tables. The first completed run incorrectly required RLS on schema_migrations. Applied the application count separately and retained ledger access denial. No service authority changed. No canaries in checked audit, diagnostic or PostgreSQL surfaces.

### Step 152 — Biometric privacy and retention testing

Reused `e98ad2d` for consent and command scoping, `baa7b93` and `9d8a552` for capture cleanup and browser privacy, `11b471b` for account invalidation, `359b6b5` for stale candidates, `eee734e` for explicit fallback. Test observations do not establish memory overwrite, backup deletion or cryptographic erasure. No new policy or data collection.

Disposable profile 152 passed in 58.66 s. Seven templates across two tenants round-tripped 512 bytes in authenticated 540-byte envelopes. Metadata only. Consent eligible at −1 µs and ineligible at equality and +1 µs. After natural expiry the ciphertext remained unchanged but unavailable. Removal audit failure (expected internal P0001) preserved the template and pending commands. Retry, renewal, withdrawal and account soft deletion each left zero targeted templates, one scoped receipt and both original decisions. Old evidence denied. Checked twelve command records including STOP, independent password OPENs for active accounts and cancellation for the deleted account. Both unrelated controls unchanged. No checked canaries in audit, notification or database log surfaces. Cluster and temporary credentials removed.

### Step 155 — Performance and load testing

Use the Step 147 harness through 0034 with FACEACCESS_TEST_PROFILE=155. Windows 11 Home 10.0.26300, Ryzen 7 5800H (8 cores, 16 logical processors), 16,154,452 KiB visible RAM. Use the pinned YuNet 2023mar and SFace 2021dec CPU artifacts, OpenCV, OpenMP and OpenBLAS at one thread each. Private challenge and recognition use one slot and the unchanged five-second deadline. Four independent SharedAdmission instances start together and wait the real 300 s. Each uses its own source budget of 30 reservations per 300 s including provisioning. The fixture's ordinary test clock is disconnected from these coordinators.

Report nearest-rank p50/p95/max in ms. Recognition includes capture, synthetic challenge, IPC, encrypted snapshot, custody and revalidation. Browser rendering and human reaction are outside this interval. Reuse Step 78 browser observations. Delivery runs from job creation to local acceptance and includes real retry delay. The Windows sampler observes the Python harness, its active children and disposable PostgreSQL client backends at 250 ms plus initial and final samples. CPU is summed observed process CPU time, divided by wall time for average logical cores. Peak working set sums sampled resident sets and may count shared pages more than once. Short-lived processes and peaks between samples can be missed. Connections include the observer. No production capacity inference.

Run on 2026-12-28 against application revision 6e368d5 with the Step 155 harness. PostgreSQL 17.12 through 0034, Python 3.11.9, OpenCV 4.13.0, NumPy 2.2.6 and psycopg 3.3.3. Initial run stopped at the SQL seed in all three phases (342.35 s, zero workloads). Escaped the modulo operator for psycopg. Fresh run passed in 452.59 s including real cold admission. Both disposable clusters and credential directories were removed.

| Workload | Completed / offered | Seconds | Per second | p50 ms | p95 ms | Max ms |
|---|---:|---:|---:|---:|---:|---:|
| HTTPS, one client | 16/16 | 2.293 | 6.978 | 126.362 | 284.803 | 284.803 |
| HTTPS, four clients | 16/16 | 2.262 | 7.072 | 535.220 | 630.586 | 630.586 |
| Mixed paced history | 10/10 | 30.969 | 0.323 | 76.315 | 192.807 | 192.807 |
| Mixed recognition | 100/100 | 66.919 | 1.494 | 629.920 | 1,071.045 | 1,388.541 |
| Mixed local delivery | 100/100 | 62.511 | 1.600 | 19,891.346 | 33,304.624 | 61,920.793 |

Two tenants per HTTPS run, two points and 51 decisions each. Eight reads per tenant, split evenly by endpoint. History p50/p95/max for one and four clients respectively were 23.852/126.362/126.362 and 531.775/574.793/574.793 ms. Statistics gave 235.588/284.803/284.803 and 535.220/630.586/630.586 ms. Exact data and receipts reconciled. No routine read failures, retries, busy responses or denials. Outside the timed profiles, one blocked tenant read returned a redacted 503 at 1,067.04 ms (55P03), with no success receipt. A sibling restricted connection succeeded during the wait and the blocked tenant succeeded after release. Observed reservations including setup and controls were 21 and 23, then 23 and 14 for the mixed fixtures.

Cold worker readiness 2,566.854 ms. First match 1,119.161 ms. All 10 warm-ups matched in 12.129 s total. Separate overlap gave one match and one BUSY in 0.008 ms. All 111 admitted snapshots contained 1,000 individually encrypted templates for one synthetic subject. Timed attempts 1–100 all matched the expected identity. Zero ≥2 s, deadline misses, retries, denials or other failures. Eleven attempts overlapped HTTPS reads and 73 overlapped delivery ticks including empty polling. The p95 met isolated NFR01, compared with Step 60 serial p95 1,235.847 ms under a different workload. Earlier Step 78 browser grant 1,099 ms including 1,078 ms pipeline time is separate evidence.

Each tenant queued 25 events across both channels. Each recorded 25 local SMTP and 25 local WhatsApp acceptances. One definite 451, one retry after at least 60 real seconds and 101 total attempts. Four ticks processed 20 each, two processed 10 each, one processed one and 39 were empty. Healthy-route delivery proceeded. A password grant with its receipt took 1,598.445 ms during backoff. No duplicate acceptance, wrong recipient, failed or unfinished job, gate command or unexplained backlog.

| Sampled workload | Samples | CPU seconds / mean cores | Working MiB initial / peak / final | Connections initial / peak / final | Max lock waits | Backlog initial / peak / final | Peak processes |
|---|---:|---:|---:|---:|---:|---:|---:|
| One client | 10 | 0.95 / 0.415 | 844.8 / 870.2 / 868.2 | 5 / 6 / 6 | 0 | 0 / 0 / 0 | 15 |
| Four incl. contention | 14 | 1.09 / 0.326 | 830.7 / 901.0 / 863.4 | 5 / 8 / 6 | 1 | 0 / 0 / 0 | 17 |
| Mixed | 256 | 73.41 / 1.097 | 3,629.7 / 3,895.0 / 3,725.2 | 21 / 25 / 24 | 2 | 100 / 100 / 0 | 63 |

Final samples precede teardown. No outstanding admission leases. After teardown zero child processes and zero other client sessions. Progress wall time includes the unattended interval after the successful run finished at 10:41:54.

### Steps 151–155 — Final affected regression

Rerun the Step 153 and 154 unittest selections together. Check a positive working set for the current process, rank 95 for 100 ordered values and strict overlap excluding a touching endpoint. Run the Step 147 harness successively with profiles 151 and 152 through 0034 against the final shared fixture. Retain the unchanged full Step 155 timed run once. No production capacity, guaranteed deletion, real-world accuracy or presentation resistance claim. Steps 81–83, 121, 134 and 136–145 retain their existing holds. Organization lifecycle writes remain disabled.

Final serial run at `3d2860c` exited zero. All 13 vision methods passed in 0.336 s, as did the Step 155 Windows working-set, nearest-rank and interval overlap controls. Disposable PostgreSQL 17.12 profiles 151 and 152 passed in 36.21 and 61.32 s respectively. Both removed test clusters and credentials. No outstanding test failures. Package diff whitespace and sensitive-pattern review passed.

### Step 156 — Backup and restoration testing

Use the Step 147 PowerShell profile through 0034 with FACEACCESS_TEST_PROFILE=156. The source harness supplies its PostgreSQL binary directory. A second, loopback-only 17.12 cluster under the restricted test root uses a new password and reconstructs role names and memberships without copying login secrets. Only the dump tool returns binary output. Custom archives remain in memory with a 32 MiB fixture cap, independent size and SHA-256 checks and AES-256-GCM bound to the snapshot label. Restore each into an empty database with exit on error and a single transaction. Compare per-tenant counts and row digests including migration and audit rows, owners, constraints, sequence positions, extensions and five worker ACLs. The test-only exposure record and epoch are independent of the dump. Neither restore can enter application service. O05/O06 still require an authoritative change ledger, selective erasure, independently approved recovery objectives and production key recovery.

Profile 156 passed in 98.36 s on 2026-12-28. A at 09:10:50 UTC was 1,334,763 encrypted bytes (1.015 s), B at 09:10:55 UTC was 1,333,513 bytes (0.812 s). Restore plus checks took 4.922 and 4.078 s respectively, excluding cluster setup. Both clusters removed. Two tenants used the same synthetic username, independent secrets, access and command history, jobs and credentials. A rolled-back event produced no second job. Each archive rejected truncation, byte modification, wrong and missing keys. Missing, stale and incomplete reconciliation controls held both databases. A recovered the withdrawn consent, three templates including the removed and deleted-account records, session, password credential, device, permission, account, preference, job and pending face OPEN. A stayed quarantined and was discarded. B had zero in all ten affected categories. Three restricted logins tested history isolation, logout, stale proof and retired-device rejection. The sibling returned three permitted history rows and recovered its synthetic contact and template through scoped custody. Wrong key and binding failed. All 23 tables retained forced RLS. No sender or command consumer ran on a restore.

Earlier runs failed on inherited Windows pg_ctl pipes and a textual CHECK comparison. Redirected non-dump tool output without inherited capture pipes. A diagnostic rerun exposed PostgreSQL's equivalent array versus element casts. Compare checks after reparsing both definitions on empty temporary tables inside rolled-back transactions. Keep constraint names and validation flags, other definitions and migration ledger comparisons intact.

### Step 159 — Bug fixes and optimization

See [review](../../docs/Step159Review.md) for priorities, source evidence, owners and retest requirements. Preserve existing controls, real-world holds and the Step 155 baseline.

The scoped pending-work check failed on the previous checklist and passed after correction. Step 43, disabled production activation and physical safety controls remained present. Verified all review links and eight distinct referenced commits against HEAD. No runtime tests repeated or new performance claims.

### Step 160 — Offline configuration checks

From the repository root with the pinned Python environment, run `python -B -m unittest discover -s tests/database -p test_offline_configuration.py -v`. Pass only synthetic in-memory descriptors to [review](../../backend/offline_configuration.py). The suite checks pinned versions against tracked files, verifies separate worker contracts, mutates fields one at a time, exercises absent and unsafe switches and intercepts network, database, process and file-write entry points. Expect silence from review and a bounded section name on rejection. Both accepted and rejected fixtures must return an empty enabled set and BLOCKED. See [verification owners](../../docs/TechStack.md#step-160--production-environment-configuration).

### Steps 156–160 — Final affected regression

Reuse Steps 129, 149 and 151 as attributed in Step 158. Keep Steps 81–83, 121, 134, 136–145 and 152–154 open. Organization lifecycle writes remain disabled. No human participation, hardware, external delivery or deployment. Production release remains blocked.

Final serial regression at `a3bc086` exited zero. Four offline tests passed in 0.159 s. Pending checklist, eight referenced revisions and review links passed. The native bench passed in 11.09 s with two 1,000-cycle runs, matching 793197d5 digests and 36 fault traces. Firmware and its tests were unchanged since the dual-target QEMU run at `06e515c`. No emulator rerun. PostgreSQL 17.12 profile 156 passed in 80.75 s. Quarantined A again exposed ten categories including three templates. B had zero affected records. Browser profile 120 passed in 52.53 s and 148 in 108.87 s. Three decisions, one simulated OPEN and two local grant emails reconciled. Profile 148 logged 17 Windows 10054 connection closure callbacks. All assertions passed and disposable cluster and credential cleanup succeeded. Package whitespace and added document link checks passed.

### Step 161 — Backend deployment

Use the Step 147 disposable command through 0034 with FACEACCESS_TEST_PROFILE=161. Windows Python 3.11.9 pip cache bodies must match backend-wheels-win64.lock. Hashes were cross-checked against cached package-index metadata. They qualify this local cache only. Use the existing external model directory. Test startup within 90 s and drain within 20 s including forced stalled-child cleanup. Roll back by selecting an intact schema-compatible directory. No migration reversal, production install or live credentials.

Profile 161 passed in 59.77 s. Two 64-file inventories from 56cd090 matched (release SHA-256 ad257843445c95f7c6329c6580708808ee05d8e537c994faaeb861644e2c0fd4). Installed 30 hash-locked wheels offline. Rejected a missing wheel, changed and missing runtime files, wrong model and incompatible schema. Two clean launches of the intact bundle passed MFA, probe, list, foreign denial and five scope denials per launch. A closed worker produced 503 while session checks survived. No residual children, listener, bundle or cluster. Prior evidence 49a0188 covers partial occupied-port startup and 1506dfd covers provider outage independence.

### Step 162 — Database deployment

Set FACEACCESS_TEST_PROFILE=162 with the Step 161 harness. It creates a hostssl-only cluster and ephemeral server pin. Bootstrap, runner and clients use verify-full. Compare grants with Step 160 plus the frozen 0034 signature digest. Provisioning shares its login with enrollment approval, authentication handles password enrollment and two reminder operations have overloads. Inspect effective worker and PUBLIC exposure, owner and membership boundaries. Rollback injection runs on a temporary copy only. Reuse 47199cc for stale and corrupt restores. Require denial on missing reconciliation even with a valid ledger. No live cutover or down migration.

PostgreSQL 17.12 profile 162 passed in 38.54 s. Two TLS waiters observed, 34 normalized checksums matched, reruns stable, injected transactional failure left neither DDL nor history, drift rejected. Checked 23 forced RLS tables, 38 service logins and 94 signatures. Plaintext, wrong CA, wrong hostname and ambiguous directories denied. Two authorized tenants reused one pooled connection across commit, rollback and denied contexts. The initial statistics snapshot obscured new waiters. Refreshing it exposed both waits. Restricted worker access to data_directory was correctly denied. Moved TLS observation to the observer without changing rights. Temporary cluster removed.

### Step 163 — Frontend deployment

Use FACEACCESS_TEST_PROFILE=163 through 0034. The fixture installs from the local npm cache with scripts disabled, selects validated static directories between requests without restarting APIs, restores the previous directory and rejects damaged updates. Reuse Step 148 for successful terminal authorization. Identical builds demonstrate repeatability and controlled selection only. External version skew and live domain cookie isolation still need review.

Node 22.20.0 and npm 10.9.3 produced matching ten-file inventories from 810119a with unchanged lockfiles. Inventory digest 9bed6213c9be4bbefc841301a27e040e93773367d3d8bfe1f85aeaca0d681da7. Profile 163 passed in 67.16 s. Verified exact document and asset bytes in both directories and after rollback, response headers, wrong Host and origin, path traversal, entry substitution, missing route, malformed and partial release rejection. Chromium reloaded four entries and verified restricted requests, scoped tokens, protected refresh cookie and storage. Initial seed returned 503. Added a bounded 30 s IPC readiness probe before the fixture write. No mutation retry or change to API timeouts.

### Step 164 — HTTPS configuration

Use profile 164 through 0034. Matrix uses paired TLS memory BIOs and disposable test CAs. Operations owns HTTPS servers, DBA owns database TLS, device security owns the device server and client CA. Review issuer, SAN, EKU and validity before switch. Stage replacement before expiry, prove a fresh handshake and isolate any failed candidate. In a compromise withdraw trust and deny access immediately. Never roll back to revoked material. For devices require the enrolled fingerprint and tenant URI on a non-resumed TLS 1.3 connection and retire before separate re-enrollment. Reuse 162 and 163 for database and browser checks. Step 137 controls reran. Actual certificate issuance, approved renewal deadlines and alerts remain external. No system trust changes.

Profile 164 passed in 39.14 s. Four TLS 1.3 trust domains rejected twelve cross-scope swaps, wrong purposes, missing client proof, wrong names, expired and future leaves. Four replacement certificates verified. Corrected two original test errors, first using a CA-issued matrix server instead of the separate pinned loopback leaf, then reading client replacement evidence at the server. Actual device listener rejected downgrade, plaintext with spoofed headers, identity substitution and replay. Observed one microsecond before and at both validity boundaries without changing system time. Retirement denied the next request on the same socket and reconnect. Sibling succeeded. No added decision, session or command across the scoped exercise. Expected P0001 rollback probes passed.

### Step 165 — Secrets management

Use profile 165 with the same isolated harness. Distinguish policy-only authorization from real worker operations. No activation or live key hot-swap path was added.
#### Synthetic custody inventory for Step 165

All references are logical identifiers. A local grant identifies tenant, purpose, principal and version. Issue only to the intended consumer and expire at lease end, test shutdown or earlier revocation. Never use these test lifetimes as operational defaults. Record action, version, outcome and correlation only. Stage replacements before expiry and on dependency changes. On compromise revoke immediately, close affected channels and pools, fence outstanding work and require a fresh authorization decision. Do not retry uncertain sends or grant requests. External policy, expiry thresholds and approval identities remain open.

| Purpose | Owner and permitted consumers | Rotation and recovery approval |
|---|---|---|
| Signing | Security, private issuer and public verifier | Security reviewer checks version cutover and invalidates compromised authority and affected sessions |
| MFA | Identity, enrollment wrap and verification unwrap | Independent identity reviewer checks factor binding and controlled rewrap |
| Contact | Privacy, profile seal and authorized delivery open | Privacy reviewer checks retained destination rights and channel binding |
| Biometric | Privacy, capture seal and isolated matcher | Privacy and security review consent and deletion ledger before any recovery |
| Email | Messaging, scoped mailer | Messaging reviewer verifies destination, consent and uncertain receipts before resumption |
| WhatsApp | Messaging, scoped sender | Separate provider authorization and template review before resumption |
| Webhook | Messaging security, route-specific signature verifier | Security reviewer verifies callback scope and deduplication after replacement |
| Database | DBA, distinct bootstrap, migration and restricted runtime clients | DBA reviews each short-lived identity, takes old pools out of service and checks grants per Step 162 |
| TLS | Operations, separate web, database, device listener and device client identities | PKI reviewer checks scope, renewal and revocation per Step 164 |
| Recovery | Recovery lead, quarantine-only restore | Independent DBA and privacy approval, never restore revoked authority |

The policy model issues no provider calls or raw values. Version selection and approval of historical recovery are fixture decisions only. Existing local workers receive keys at construction. Tests replace processes and prove stale handles fail. There is no verified hot reload, online rewrap, distributed cache revocation, live multi-version verifier, external vault, production rotation or durable dual-approval service. Do not enable any of those paths based on the rehearsal. Reuse Step 156 for deleted-template quarantine, Step 148 for actual explicit fallback and Steps 103–105 for local delivery and signed callbacks.

Profile 165 passed in 32.89 s and again in 37.78 s after expanding leak checks. Exercised 19 bindings and 10 purposes, wrong principal, purpose, tenant, operation, unknown version, inline input, interrupted rotation, sibling continuity, revoked use and restricted historical recovery. Real private MFA, contact and synthetic template workers rejected substitution. Replacement and restart rejected the earlier template. Argon2id control succeeded, logged-out session denied and no commands, decisions, templates or jobs persisted. No canaries observed in scoped runtime arguments, backend bundle inputs, local frontend artifacts, responses, readiness, output, audit or PostgreSQL log. Temporary keys, processes and cluster removed. No claim of forensic erasure.

#### Repeating the isolated package

From a clean development checkout in a fresh PowerShell 7 process on the tested Windows host, use the pinned Python environment, verified model directory, PostgreSQL 17.12 binaries with the approved extensions, Node 22.20.0, npm 10.9.3, installed Playwright/Chromium test tooling and populated package caches. Use the previously verified frontend workspace for the browser driver. The two release builds use separate temporary archives. No real environment file or account is required.

```powershell
$env:OPENBLAS_NUM_THREADS='1'
$env:OMP_NUM_THREADS='1'
$env:FACEACCESS_VISION_MODELS=Join-Path $env:LOCALAPPDATA 'FaceAccess/vision/models/48b10fa505aeb51fbd127fc60a5c660040e823b7'
$python=Join-Path $env:LOCALAPPDATA 'FaceAccess/vision/cpython311-win64/Scripts/python.exe'
& $python -B -m unittest discover -s tests/database -p test_offline_configuration.py -v
if ($LASTEXITCODE) { throw 'Offline preflight failed' }
$failed = @()
foreach ($step in 161..165) {
    $env:FACEACCESS_TEST_PROFILE = "$step"
    pwsh -NoProfile -File tests/database/Invoke-TenantIdentityIntegration.ps1 `
        -PostgresBin 'C:\Program Files\PostgreSQL\17\bin' -ActivationPython $python `
        -ThroughMigration 34 -AdministratorLoginOnly -RoleAdministrationOnly `
        -BiometricAuthorizationOnly -GateHistoryOnly -LocalDemo -DemoVerify
    if ($LASTEXITCODE) { $failed += $step }
}
Remove-Item -LiteralPath Env:FACEACCESS_TEST_PROFILE
if ($failed.Count) { throw "Failed profiles $failed" }
```

Require the profile-specific pass messages and successful cleanup for each run. Recheck the signature fingerprint against reviewed grants for any future schema change. Do not refresh the expected digest just to accept drift. Compare backend hashes only for the same commit because the manifest embeds the revision. Offline wheel hashes establish equality with the pinned cache. Independent upstream provenance review remains a release gate.

### Steps 161–165 — Final affected regression

The rehearsal used local dependencies and temporary resources only. No live deployment, payments, provider delivery, real biometrics, public listener, hardware or machine trust changes. Retain independent release provenance, capacity, database recovery and erasure, real hosting and certificate operations, external custody and rotation gates. Organization lifecycle writes and all other release switches remain disabled. Steps 81–83, 121, 134, 136–145, 152–154, 156–158 and 160 retain their existing holds. No work beyond this package.

Final serial regression on Windows at `e56fa59` exited zero. Step 160 preflight passed four tests in 0.153 s with all seven switches off. Profile 161 passed in 54.40 s (matching 64-file inventories, 30 offline wheels, manifest SHA-256 cc5320e106b0156a8a4ee924bc4fe2bd3c08fd9e5c5b4f8c51020dc77cb62082). Profile 162 passed in 33.96 s with the same 38-login and 94-signature fingerprint. Profile 163 passed in 69.74 s with the same ten-file digest and four Chromium entries. Profile 164 passed in 34.90 s including all twelve trust swaps, actual TLS 1.3 revocation and valid sibling. Profile 165 passed in 41.49 s across 19 operation bindings with no observed canary leaks. Five disposable cluster and credential cleanups confirmed. No final tracebacks or connection resets. Reviewed changed files, whitespace, sensitive patterns and commit ancestry. No tracked runtime, migration or privilege changes.

### Step 166 — Automated backups

Use the Steps 161–165 PowerShell harness with FACEACCESS_TEST_PROFILE=166. A test-only supervisor serializes starters and retains keys and manifest independently in memory across scheduler restarts. Simulate an interruption after atomic hard-link publication. Authenticate slot, UUID, source, migration head and version. Timeout and partial-write faults are injected. No service, OS schedule, persistent backup or pruning. Only disposable test data lives within the harness. Supervisor loss and independent recovery remain external.

Profile 166 on Windows PostgreSQL 17.12 passed in 69.93 s. Three 02:00 UTC slots included a delayed tick and two competing starters. A second gap recorded two misses and one latest catch-up. Four authenticated publications remained intact through five injected failure modes with two attempts and one terminal event each. Dry-run selected only slot 1. Simulated age at catch-up was 1 microsecond. Scheduled ciphertext 1,333,470 bytes. Quarantined restores checked in 3.265 s (ten stale categories) and 3.171 s (all zero) with restricted identities, preserved sibling and no admitted consumer. Temporary cluster cleaned up. Added and checked the Step 160 wrapper separately for the final regression.

### Step 167 — Monitoring and error reporting

Run python -B tests/database/monitoring_review.py with root and tests/database on PYTHONPATH. Injected 5 s cadence, 1 s timeout, 15 s stale limit, clock regression, death and restart are independent of release state. CPU and memory are process samples. Pool wait, queue, latency, safety and backup ages are synthetic. Reuse 3d2860c for observed contention, 1506dfd for provider outage, a8b0681 for worker loss and 06e515c for independent emergency controls. No public health endpoint or telemetry export.

Windows Python 3.11.9 monitoring_review.py passed twice including invalid metric values on the final run. One producer offered 1,000 observations to a stalled sink. 64 queued, 936 drops counted, 64 drained, none left. Peak record 300 bytes, maximum injected lag 1,000 ms. Final loop wall time 2.078 ms, working-set delta +20,480 bytes. CPU delta below counter resolution (previous run 15.625 ms). Seven open and recovery pairs, two additional recovery incidents, two lost transitions explicitly counted. No canaries exposed. Simulated OPEN and obstruction stop succeeded, missing authority denied.

### Step 168 — CI/CD pipeline

Run `pwsh -NoProfile -File Test-LocalVerification.ps1 -ReviewedCommit <reviewed-full-HEAD> -BaseCommit <reviewed-full-ancestor> -PairBuilds` only from trusted reviewed sources on a dedicated nonprivileged offline Windows test account without host credentials. Never run fork code. The command trusts its own launcher and installed tools. Its environment allowlist and clean local clone do not sandbox arbitrary code. Use Python 3.11.9, PowerShell 7.6.11, Git 2.56.1, PostgreSQL 17.12, Node 22.20.0, npm 10.9.3 and the offline caches from 161–163. One local session mutex, 30 s utility, 120 s npm and 360 s suite limits. Preserve the redacted stdout manifest locally. Diff selection adds jobs to mandatory controls and pins including 34 migrations. Fault injections use synthetic input bytes and child processes. Reuse actual missing-wheel and corrupt-build tests from 161/163. A matching synthetic reviewer yields reviewable only. External CI, current advisory data, runner isolation assurance and real approvals remain open.

Reviewed 06e25e0 against 971d7eb with -PairBuilds. Offline profiles 161 and 163 passed in 50.500 and 61.796 s. Normalized backend digest c62fe45b5ba0012a549eaa2aa31016ccfa1c33183ee917683b280f07bb75798d and frontend digest 333144ceac17fe7a63e89018fcc39d61e6aeb17a129adc78fda40b26aed851ab. Profile 167 passed in 1.735 s and again in 2.078 s with required success markers. Four selection fixtures, seven failure/cleanup paths including killed sleepers and six review cases passed. Zero promotions. Local vulnerability intelligence unknown. Reuse 5b0c0f2 for unchanged DB, TLS and custody and 8f8439b for native regression.

### Step 169 — Production verification

See the readiness review in `docs/ReleaseReview.md` for per-requirement gate owners, carried evidence, unknowns, expiry and rollback conditions. Run `production_review.py` with the repository and tests/database on PYTHONPATH. No live changes or actual signatures. Keep lifecycle writes off.

The initial source count detected three repeated decision references. Counted distinct register IDs while retaining exact summary uniqueness. Python 3.11.9 production_review.py passed 40 negative gate cases, seven switch attempts and one complete synthetic example, all BLOCKED. Four in-memory drills showed 300–600 ns containment and 4,000–16,000 ns fallback or quarantine selection. These measure fixture logic only. Candidate corruption selected a compatible fallback. Schema, trust and recovery failures quarantined. No invalidated grant, send or start. Local STOP, egress and permitted history survived.

### Step 170 — Final GitHub organization

Run `delivery_review.py` with the repository and tests/database on PYTHONPATH in a clean local checkout. See `docs/DeliveryReview.md` for branch comparison, visual inspection of 18 diagram versions, exclusions, owner review, unknown remote controls, missing notices and pending handoff prerequisites. No downstream deliverable started.

At c970845 the initial scanner flagged 223 historical versions on generic user paths. Verified API and documentation false positives. The allowlist initially refused the firmware Python verifier and C tests. Added the reviewed types. Seven synthetic controls, 2,204 reachable blobs, 362 tracked files, relative file references and eight diagram pairs checked. Two clean extractions matched all files and archive SHA-256 6c69a792ad710ee4fe22c740b416400f5eb683fbff473b3861118ee66b299baa. Zero unexpected paths or remaining high-risk matches within scope. Both ephemeral outputs removed.

### Steps 166–170 — Final affected regression

BLOCKED remains mandatory. Synthetic supervision, fault injection, review fixtures and local history checks provide no live scheduling, independent recovery, current vulnerability intelligence, production or distribution assurance. See `docs/ReleaseReview.md` and `docs/DeliveryReview.md`. Retain every prior privacy, hardware, lifecycle, operational and independent approval hold.

Ran `Test-LocalVerification.ps1 -ReviewedCommit f2784a924e1ca2b023a9efb3bd980737996fa012 -BaseCommit 27e780f8a5151345c20dc284b07d2d3ecbc04f20 -PairBuilds`. Broad selection for shared harness changes. All ten serial jobs passed. Elapsed seconds by job were 161 72.282, 162 38.421, 163 85.907, 164 34.828, 165 39.625, 166 83.312, 167 1.563, 169 0.562, 170 37.282 and native bench 13.468. Windows x64, Python 3.11.9, PostgreSQL 17.12, PowerShell 7.6.11, Git 2.56.1.windows.2, Node 22.20.0, npm 10.9.3. Backend manifest SHA-256 1f8754208b17f43e75c496055bb3d11ef1e55ad2a15c6e3444e4ceca0499da88. Frontend inventory SHA-256 333144ceac17fe7a63e89018fcc39d61e6aeb17a129adc78fda40b26aed851ab. Reviewed input digest 95cf0b795451776c07c0eaea799c9e0aa09c845fbdd090853baf8dc445d61275. Two matching ephemeral exports on the expanded 364-file revision. Cleanup confirmed, zero publications. Reviewed source changes, whitespace and sensitive patterns. Timings include review and prior checkpoint pushes through the stated cutoff.

### Recovery 121 — Extend the disposable lifecycle fence

Disposable PG 17.12 through 0034 -BrowserStep 121. Corrected a missing prepare_notification overload permission. Final 79.41 s pass includes 12 ticket purposes, wrong tenant and replay, observed OPEN lock waiter, disabled verification, supervisor kill after acceptance, lost handle across restart, unknown outcome and signed replay, existing 10/15 s drain, dual approval, rollback, sibling, STOP and egress cases. Partial. Ticket tests do not retrofit all live issuers, pending approvals or enrolled device consumers. The application platform transition still has no approved executable grant. Only the disposable observer performs fixture transitions. The private recording pipe does not fence legacy adapters or prove OS-wide transport exclusion. Full cutover, mixed-worker and process-tree attestation, all STOP/closure and provider races remain gates. Lifecycle writes stay disabled.

#### Step 152 disposition inventory

Only the disposable 152 fixture owns dry152. Its synthetic ticks, two failure limit and maximum 16 selections are test parameters. Section 8.3 of the schema remains provisional. No installed retention job.

| Boundary and owner | Trigger, restriction and evidence |
|---|---|
| Capture, probe, IPC and cache • vision | End or cancel the attempt, close handles and discard transient data. Reuse 58–60 and 123 cleanup and stale candidate checks. Invalidate cached authority immediately even under hold. No media or RAM erasure assertion. |
| Live template and key reference • privacy and custody | Consent expiry denies use immediately. Select overdue shadow copies by tenant and generation only under a recognized policy. Recheck hold, revision and consent at disposition. Quarantine unknown policy, escalate after two simulated custody failures and never grant use during a hold. Existing removal/withdrawal paths retain their atomic effects. |
| Consent evidence, commands and history • DBA | Keep minimal permitted evidence. Observe committed scoped removal only. Preserve decisions, STOP and unaffected history. Reuse 52 cancellation and 179 password fallback. |
| Logs, public projection and messages • service owners | Keep aggregate counts only. Reuse browser and capture checks. Inspect audit, database diagnostics and notification canaries. Escalate any exposure. |
| Archive and replicas • recovery owner | Supply opaque object generations and restrictions independently to recovery. Keep archived ciphertext quarantined. Loss of an active row cannot prove selective destruction. Resolve O05/O06 policy, conflicting holds and recovery before release. |

### Recovery 152 — Check retention selection and transactional deletion records

FACEACCESS_TEST_PROFILE=152 via LocalDemo DemoVerify through 0034 passed in 57.28 s after fixing integer range binding. Eight synthetic ticks, two tenants, two committed shadow receipts, two pending (one escalated), four real fixture deletion paths, audit rollback, encrypted controls and metadata checks passed. Reused 179 isolated password fallback. Partial pending O05/O06, institutional policy and external selective erasure evidence. Synthetic key separation and reconnection do not demonstrate physical deletion or real custody recovery.

### Recovery 156 — Reconcile the stale disposable restore

FACEACCESS_TEST_PROFILE=156 through 0034 passed in 103.47 s. Encrypted A/B were 1,334,760 and 1,333,528 bytes, captured five seconds apart. A exposed all ten categories including three deleted templates before replay. Rejected missing, reordered, duplicated, substituted and stale signed tails. Interrupted event two, resumed 14 records and repeated replay. Both reconciled restores had zero target exposures, valid sibling controls, preserved history and restricted probes. Restore checks took 5.782 and 4.734 s. Partial. Both targets remained quarantined. The synthetic head is separate from the archive but still process-local. No disaster-durable witness, live lifecycle integration, external erasure, real key recovery or recovery objective approval claimed.

### Recovery 166 — Recover scheduled publication after supervisor loss

FACEACCESS_TEST_PROFILE=166 through 0034 passed in 117.36 s. Four abrupt exits, eight contenders, two-attempt quota ceiling, corrupted replica, wrong key, manifest substitution and two deduplicated publication alerts. Retention dry-run repeated across exact tick boundaries. A, verified primary and three-day-old simulated fallback remained quarantined (5.281, 4.797, 4.015 s restore checks respectively). Replayed 14 restrictions on A. Partial. No persistent timer or pruning. Only the publication supervisor was destroyed, with the independent synthetic custodian retained. Durable off-host custody, storage guarantees, service identities, operating targets and witnessed disaster rehearsal remain pending.

### Recovery 121 follow-up — Pin reserved approvals and verify offline closure

-BrowserStep 121 on disposable 17.12 through 0034 passed in 73.30 s. Rejected substituted and expired signatures and exercised local simulated passage, safe closure and emergency release while PostgreSQL was down. The remaining application integration and external gates still apply.

### Step 121 application recovery

Use the established PowerShell PostgreSQL 17.12 harness with -ThroughMigration 35 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly -BrowserStep 121, the isolated vision interpreter and local models. This selects application_lifecycle.py instead of the historical 0034 standalone barrier. The migration and rerun passed with 23 forced-RLS application tables, three private forced-RLS tables and interrupted, repeated backfill for active, suspended and deleted synthetic organizations.

The 0035 application run exercised HTTPS login and manual commands, mTLS password and synthetic face decisions, both notification providers, transient rejection, unknown response and receipt deduplication. It observed an advisory wait, verified sibling pinning, injected audit failure at four transitions, rejected stale workers and required pending and acknowledged STOP and CLOSE to finish. Windows process accounting exposed a second venv launcher process. Starting the pinned base interpreter with explicit packages produced one process and zero remaining after exit. A gateway killed during a local verification challenge could not clear the durable admission. After quarantine the independent job observer confirmed closure. No real recipients or gate hardware.

**Step 121 interruption checkpoint.** The 0035 run in `application_lifecycle.py` checks all service EXECUTE mappings against the API catalog, worker membership and direct table/column restrictions, a failed inventory cutover, and fresh device and proof consumers after reactivation. The gateway is killed after local challenge acceptance. A durable unknown outcome and independent Windows job exit are both necessary. A separate unwitnessed admission remains pending across database restart. No live provider, production authority or hardware participates.

### Step 121 race and failure verification

Run the same 0035 command above, then the same harness at 0034 for the ordinary application regression. With the repository root and `tests/database` on the isolated interpreter's import path, run `python -B tests/database/platform_approval_test.py` and `python -B -m unittest test_delivery_limits test_offline_configuration`.

* Mutations first. A real pending STOP protects the active tenant. Each restricted rotation, enrollment and authorization holds its transaction until PostgreSQL reports the waiting platform backend. Each commits. The transition defers and the STOP completes.
* Suspension first. Queue the transition ahead of distinct restricted backends. Observe lock contention, then release. No second rotation, enrollment, old password decision, delayed synthetic capture grant or acknowledged OPEN start succeeds. The sibling remains eligible. A started OPEN instead defers suspension until its result is recorded.
* Transport. The loopback gateway loses a supervised child before payload release, loses its gateway process after inbox acceptance and later loses both gateway and observer. Require zero first-case deliveries, witnessed closure after durable unknown for the second and continuing quarantine for the last. Never treat a lost handle or database restart as process death.
* Timing. Test signature expiry while blocked and observe the real drain independently of the controlled monotonic boundary probes at 9.999, 10, 10.001, 14.999, 15 and 15.001 seconds. Do not relax either lock or drain limits for test overhead.
* Scope. These checks use synthetic enrollment, mTLS peers, PostgreSQL, Windows job objects and loopback transports. The operator assertion keys and login generations come from the disposable supervisor. This does not establish independent host administration or live provider control.

Final isolated results on 2026-12-28. The 0035 run passed after splitting an over-contended test into observed orderings. The original combined queue hit SQLSTATE 55P03 twice. The 500 ms transition lock limit remains unchanged. The revised test holds a successful operation before queuing the transition, then tests the reverse order with separate waiting connections. It also rejects transaction tenant substitution, checks connection reuse and compares private execution privileges across the provisioned logins. A stale device waiter behind reactivation failed. A conflicting late receipt during suspension was denied, the valid one applied once, and the duplicate had no effect. A real lost-observer run requested termination at 10.015 s (15 ms polling overhead) and returned pending at 15.000 s. No closure was inferred. The controlled threshold checks passed separately.

### Package A • 0035 authority

The existing Step 121 application run now compares every API and lifecycle catalog entry against lifecycle_contracts.txt and the effective service login matrix. The disposable legacy queue login loses login, password and membership, its open backend is terminated and reconnect fails before cutover. Verify both generator overloads for current, stale and sibling contexts. Hold the original three TLS sockets across drain, suspension and reactivation. Verify stale denial independently from fresh principal and live peer controls. Do not infer actual host credential destruction.

The same Package A run now starts run_notification_delivery with no custody or receipt connection and run_notification_service with no verifier decryption channel. The two gateways deny the opposite purpose. The SQL observer checks actual jobs while the private supervision and settlement processes handle the lost provider responses. An accepted local WhatsApp job interrupted before persistence and an interrupted verification challenge both require witnessed exit and correlated UNKNOWN. A lost observer still blocks. Exact monotonic checks remain distinct from measured scheduling overhead. Current preflight of synthetic enrollment evidence must succeed before a fresh consumer rejects that evidence after reactivation. The facial pause now follows matching, complementing the previous capture pause.

### Package A • final verification scope

Run the existing Step 121 invocation above at 0035 with the isolated Windows vision interpreter and local model directory. The same flags with 0034 select ordinary compatibility checks. Run the paired-approval script and the delivery-limit and offline-configuration units separately.

| Risk | Application observation |
|---|---|
| Stale evidence | Stage an actual password login and obtain live facial enrollment preflight. Delay a match before private authorization. After drain, reject stale MFA, token and peer operations. A fresh principal must reject the previous enrollment binding. |
| Simulated access | Compare two decision-only grants with two command-producing grants on the same fixture. Require exactly the two automatic commands, then their cancellation and no further decisions from stale requests. Deny revoked remote OPEN, STOP and CLOSE while preserving local release and safe closure. |
| Commit uncertainty | Close the reply pipe for each transition. Resolve status on a separate restricted connection by the original tenant and request. Require empty foreign and random lookups. Keep replay tests independent. |
| Safety under loss | Retain the existing observed advisory waits, protected receipt rollback, offline passage, obstacle stop, release and restart checks. Never infer physical behavior from these simulations. |

Final 2026-12-29 application result at 0035 passed. A changed destination invalidated the delivered code. A second confirmation delayed across suspension failed. A queued retry, expiring-term reminder and security alert were cancelled with no extra provider calls. The missing-witness trial requested termination once at 10.032 s and returned pending at 15.000 s. The independent boundary probes passed. The 0034 browser and recovery run, approval preflight and six focused unit checks passed. No live provider, human face or physical actuator participated.

### 2026-12-29 — Package B · 152 · Biometric retention

`FACEACCESS_TEST_PROFILE=152` via `Invoke-TenantIdentityIntegration.ps1 -ThroughMigration 34 -LocalDemo -DemoVerify` passed. Seven synthetic templates, four committed deletion paths, rollback, interrupted shadow receipt and restart, changed generation, hold, consent and tenant status, two unaffected controls and retained access history. Two shadow receipts, two pending, one escalated. Reused Step 179 password fallback evidence. Disposable cluster removed. Synthetic policy only. No purges, erasure assurance, institutional policy approval or new key custody claim.

### 2026-12-29 — Package B · 156 · Restore reconciliation

Profile 156 through ordinary 0034 ran first. Pre-change A exposed all ten categories and three synthetic deletions. Interrupted event two, resumed and repeated 14 restrictions. Reconciled A and post-change B with zero remaining exposures, preserved history, sibling controls and restricted probes. Missing and stale heads, archive substitution, lost keys and changed holds failed closed. The separate disposable `-ThroughMigration 35 -RestoreQuarantineOnly` run passed on two archives and two synthetic tenants. Verified revision 1 against missing, 0 and 2, orphaned pending approval, unresolved UNKNOWN sender and zero transferred login mappings. Corrected multi-tenant fixture insertion by isolating transactions and fixed the shared restore helper to use the control connection identity. Automatic review rejected running the Step 121 application profile outside Package B. The narrower archive-only path uses existing 0035 tables and artificial orphan rows, without platform calls. It does not retest live transitions or grant service access. Both profiles use `Invoke-TenantIdentityIntegration.ps1 -AdministratorLoginOnly -RoleAdministrationOnly -BiometricAuthorizationOnly -GateHistoryOnly` with the isolated interpreter and PostgreSQL 17.12. For 0034 add `-LocalDemo -DemoVerify` and select `FACEACCESS_TEST_PROFILE=156`. For 0035 omit demo and browser flags. Independent durable custody, disaster recovery, erasure assurance and approved recovery objectives remain external.

### 2026-12-29 — Package B · 166 · Scheduled fallback recovery

Profile 166 through 0034 passed with release holds. Three slots and catch-up, two missed slots, four interrupted supervisor processes, eight competing starters, quota retry ceiling, two deduplicated publication alerts and dry-run retention. Rejected changed manifest, corrupt replica, wrong key, missing and stale heads. The three-day simulated fallback exposed all ten categories before interrupted replay of 14 restrictions. Both targets reconciled to zero remaining exposures and stayed quarantined. Restore checks took 6.063 and 4.594 s. Use the ordinary Step 156 command with `FACEACCESS_TEST_PROFILE=166`. The stale scheduled fallback replaces the separate unscheduled A restore in this profile. No persistent timer, actual pruning, service admission or external recovery claim. The independent synthetic custodian survives supervisor loss. Durable off-host witness storage and key recovery remain outstanding.

### 2026-12-29 — Package B · Final affected regression

Serial regression on `969f928` passed 4/4, 08:32:44–08:37:39 Beirut (4 min 55 s). Through 0034, retention took 56 s and ordinary restoration 90 s. The separate 0035 restore-only profile took 39 s. Scheduled recovery through 0034 took 107 s. Both older restores detected all ten exposure categories including three synthetic templates, resumed 14 restrictions after interruption and reached zero remaining exposures. Both 0035 archives had zero worker login mappings. All six restores remained quarantined. Each disposable cluster and its credentials were removed. All seven release switches remain off. Ordinary lifecycle writes and protected initial administrator delivery remain disabled. No real purge, backup deletion, task installation or deployment. Owner policy, independent deletion and recovery assurance, off-host custody and operational disaster rehearsal remain outstanding.

### Package C · Step 137

The focused authentication profile on Windows with disposable PostgreSQL 17.12 through 0028 and both Step 136 QEMU images passed. Enrolled identity and fresh reconnect matched tenant, controller, type and point. Expired leaf, substituted fingerprint, foreign tenant and wrong point could not start the pending OPEN. Retirement cancelled it and denied identity on the retained socket and reconnect. Zero gate events. The core remained inhibited. Corrected the wrapper to use the harness process exit code because the final pg_ctl probe returns 3 on successful shutdown. See the [firmware reproduction instructions](../../firmware/README.md). The new profile invokes the existing disposable controller harness. No database or backend privilege changes.

### Package C · Step 138

Step 138 passed on ESP32 WROOM and ESP32-C3 with the Step 136 builds and separate disposable PostgreSQL 17.12 runs. Each verified automatic password and synthetic face OPEN, manual OPEN/CLOSE/STOP, blocked closure, interrupted travel both ways, restart, reconnect, expiry, substitution, duplicate rejection, rollback, lost replies and fresh recovery. Per run 16 start and 15 outcome receipts matched the expected SIMULATED history. The final revoked peer could not finish its outstanding start. Reused the bounded diagnostics checks with no extra decisions or commands.

Add `-Step 138` to the Step 137 command. Each new virtual boot begins with a fresh clock and an inhibited sample. Clear proof precedes deliberate reset by 20 simulated ms. The host receives the harness-supplied command ID and calls the existing `/device/simulation/start` over mTLS. Only the twelve decimal sample fields cross the local QEMU stdin boundary. Five decimal results return via stdout. The host maps the returned motion and command codes to the original IDs for `/device/simulation/finish`. A lost or rejected dispatch can only contribute a host fault. No HTTP, TLS, acknowledgement IDs, certificate material or host deadlines cross this boundary. No automatic network dispatch, board transport, physical movement or watchdog timing is demonstrated.

### Package D · 139 · Gate movement

Step 139 passed on ESP32 and ESP32-C3. Each traversed four positions in both directions, completed only after endpoint feedback and halted halfway on cutoff loss without restart. Three ordered SIMULATED events per target matched the ack, start, result, command status and event correlations in disposable PostgreSQL 17.12. See the [software bench instructions](../../firmware/README.md).

### Package D · 140 · Obstacle detection

`Test-FaceAccessBench.ps1 -LoadStep 140` passed five hazards per target. Blocked beam stopped movement. Unknown beam, absent validity proof, contradictory endpoints and a 101 ms old observation latched faults. All ten traces held position on the same sample and through clear samples, repeated passage and restored link. See the [software bench instructions](../../firmware/README.md).

### Package D · 141 · Safe closing

`-LoadStep 141` passed on both targets. The second CLOSE remained ACKNOWLEDGED with no start or event after reconnect. The first stopped on simultaneous obstruction and link loss. Confirmed exact receipt order, replay denial, a lost finish reply reconciled by the original IDs, no restart after clearance or mid-travel reset and successful closure only on fresh authority after explicit recovery. See the [software bench instructions](../../firmware/README.md).

### Package D · 142 · Emergency exit

`-LoadStep 142` passed boot release and four offline midpoint cases per target. STOP alone, release alone and both together took priority over obstruction. With invalid proof the controller latched a fault while preserving STOP and release. All eight subsequent OPEN/CLOSE intents per target were denied with no change in load position. See the [software bench instructions](../../firmware/README.md).

### Package D · 143 · Connection and power failure

`-LoadStep 143` passed on ESP32 and ESP32-C3. Mid-OPEN disconnection stopped travel. Mid-CLOSE simulated power and proof loss faulted. Verified inhibited reboot, stale command and receipt rejection, premature and held reset denial, fresh clearance and deliberate reset before a new CLOSE. Zero unintended restarts and three correlated simulated outcomes per target. See the [software bench instructions](../../firmware/README.md).

### 2026-12-29 — Package E · 160 · Reconcile ordinary environment inventories

`python -B -m unittest discover -s tests/database -p test_offline_configuration.py` passed 5/5. Matched 25 direct pins to 30 locked wheels, 39 worker scopes to 92 distinct API names from the 34-entry ordinary manifest and rejected 168 individual field changes. All seven switches remain off. The descriptor is offline evidence only. Step 162 checks actual login mappings and overloaded signatures. Preserve the initial administrator delivery hold.

### 2026-12-29 — Package E · 161 · Isolate the ordinary backend bundle

Profile 161 passed in 81 s through ordinary 0034. Two matching 64-file inventories from `345dd6f`, 30 verified offline wheels, manifest SHA-256 `48676a30564ecfb21a5c588672a900557d35766c0c46ecc8e59d310f9b25e216`. Both launches verified seven explicit disabled switches, worker isolation and tenant denial. Refused 0035, injected cohort and incomplete or tampered inputs. Worker loss returned 503. Cluster and credentials removed. Use the existing Step 161 disposable command. No frontend, firmware or model rebuild. Only packaging changes, no source environment cutover or activation approval.

### 2026-12-29 — Package E · 162 · Check ordinary deployment and fenced archive rollback

Profile 162 passed in 45 s (PostgreSQL 17.12, 34 checksums, 23 forced-RLS tables, 38 logins, 94 signatures, verified TLS, two waiters and rollback). Profile 156 passed through 0034 in 106 s. The older snapshot exposed all ten categories including three synthetic templates. Fourteen restrictions survived interrupted replay and brought exposure to zero. The newer archive matched. Three temporary login retirements per archive rejected reconnect. Separate 0035 restore-only run passed in 36 s with two fenced tenants, two snapshots and zero trusted login bindings. All four restores stayed quarantined. Disposable clusters removed. Run 162 then the two Step 156 commands in Package B order. Use only `-RestoreQuarantineOnly` for 0035. Recovery tests compare synthetic evidence in quarantine. No ordinary migration, live transition, production admission or real deletion.

### 2026-12-29 — Package E · 164 · Verify restricted host HTTPS channels

Profile 164 passed in 44 s. Twelve matrix swaps and two actual listener trust swaps rejected. Valid peers confirmed both foreign routes absent. TLS 1.3 leaf validity, purpose, renewal, retirement on an open connection and reconnect, and sibling control passed. First probe omitted the browser origin and activation header and failed before reaching the expected 404. Corrected the request and reran. Disposable credentials and cluster removed. Use profile 164 through 0034. The matrix uses four disposable authorities. The separate live device fixture uses its own local CA. Reuse Package A private gateway channels and Step 162 database TLS. All TLS observed on the host. Device PKI, board time, board TLS and independent external trust remain pending.

### 2026-12-29 — Package E · 165 · Check missing custody and retired material

Profile 165 passed in 54 s. Ten purposes, 19 policy bindings. Seven provider failure diagnostics included in scoped canary checks. No canaries observed, residual workers, private key files or unauthorized access effects. Temporary PostgreSQL and credentials removed. Reused Step 162 retired restore login checks and Step 164 peer revocation. Package A paired approval keys, generation-pinned database workers and gateway delivery and challenge channels remain disposable-only. Package B archive encryption, manifest authentication and independent restriction signing stay separate quarantine concerns. None grants an ordinary deployment credential. Replacement tests prove cold restart only. External custody, live rotation and forensic erasure assurance remain open.

### 2026-12-29 — Package E · Final affected regression

Final serial check at `e9ea027` passed 7/7, 10:01:46–10:07:32 Beirut (5 min 46 s). Offline validator 5 s, backend 66 s, ordinary database 43 s, ordinary 0034 rollback 93 s, separate 0035 archive-only quarantine 38 s, host HTTPS 44 s and custody 52 s. Both backend inventories matched (64 files, 30 wheels, revision-bound manifest SHA-256 `1845817388cc6d00e187b4b92d3f5f4dc82a5dd4d816dd7cccc18f028efe76e2`). The 94-signature fingerprint was unchanged. All four restores stayed quarantined. Six disposable cluster and credential cleanups confirmed, zero tracebacks. Reviewed the 12 changed paths and whitespace. No migration, firmware or frontend changes. The ordinary baseline remains 0034. Use 0035 only in the disposable harness. All seven production switches, ordinary lifecycle writes and protected initial administrator delivery remain disabled. Preserve external deployment, independent recovery, PKI, key custody, privacy and physical assurance holds.

### 2026-12-29 — Package F · 167 · Monitoring and error reporting

`monitoring_review.py` passed seven routes and a separate 1,000-observation recovery flood (64 retained, 936 dropped, two opens and two recoveries, four throwing sink failures counted, no canary disclosure). `-ThroughMigration 35 -RestoreQuarantineOnly` passed real archive discrepancy and pending drain reporting for two quarantined snapshots, zero trusted login bindings and disposable cleanup. No live alert service.

### 2026-12-29 — Package F · 168 · Local CI/CD verification

`Test-LocalVerification.ps1` clean clone of `4a2181e` with equal base passed preflight, 15 selection cases, seven failure paths and six review cases. Zero workload jobs by design. Hosted CI guard refused a local CI flag. Corrected a planner edit in the link loop and reused the delivery link pattern after a PowerShell expression in Installation.md triggered a false link failure. Original pin verified in the isolated checkout, not the working tree with mixed line endings. Release BLOCKED, zero publications.

### 2026-12-29 — Package F · 169 · Production readiness

`production_review.py` passed 52 unique requirements and 15 decision records, 43 invalid review cases and seven switch checks. Eight inert drills selected one compatible candidate fallback and seven quarantines including unresolved drain, missing witness, custody loss and monitoring failure. Even valid synthetic records remain BLOCKED. No independent approval inferred.

### 2026-12-29 — Package F · Combined verification

Initial combined preflight caught an incorrect relative link in docs/DECISIONS.md. Corrected it and reran `Test-LocalVerification.ps1` on full revisions for `2ffe186` against `b3ec41a`. Passed 6/6 from 11:30:25 to 11:34:32 Beirut (247 s). Job seconds were 156 90.969, 160 1.344, 166 106.359, 167 1.813, 169 0.625 and separate disposable 0035 archive-only 31.578. Ordinary baseline stayed at 0034. No artifacts built, cleanup confirmed, vulnerability feed unknown, release BLOCKED and zero publications. Overall wall time includes the interrupted Step 168 commit approval and retry.

### 2026-12-29 — Package G · 170 · Repository review and owner checklist

At `360f63f` the existing delivery history and inventory functions passed on 2,600 reachable blobs, 393 paths and 1,287 local links. Compared lockfiles, diagram pairs and academic sources against `2c8f107`. No changes to those inputs. Independently expanded the 13 action rows to exactly 33 distinct outstanding step numbers. Prior private archives retained. Only local refs and scoped exposure patterns reviewed.

### 2026-12-29 — Package G · 180 · Private delivery candidates

`delivery_review.py --stage-180` passed both inventories, extraction, fixed metadata and matching hashes across 393 payloads plus manifest. 1,289 local references checked per candidate. Reread ZIPs byte-identical. Fresh B extraction passed manifest and release review (52 requirements, O01–O15, seven switches disabled). Initial automatic review interrupted the smoke request before launch. Approved retry passed `Start-FaceAccessDemo.ps1 -IsolatedSimulation -Smoke` in 67.86 s with offline npm, four origins, administrator login and cleanup. Ordinary schema 0034, no lifecycle activation. Overall interval includes the interruption.
