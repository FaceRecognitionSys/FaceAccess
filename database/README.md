# FaceAccess database setup

The repository contains a [versioned migration runner](Invoke-Migrations.ps1), a [migration plan](MigrationPlan.md), [role bootstrap scripts](bootstrap/) and a [database test plan](../tests/database/README.md). The [privilege matrix](PrivilegeMatrix.md) documents the restricted service ACLs and reviewed routine grants.

## Read-only verification

Use the installed PostgreSQL 17 client tools from PATH or their local installation directory. Set the intended connection target outside the repository through an approved libpq service profile or local connection settings. Supply authentication through an approved local password file or the interactive prompt. Do not paste passwords or credential-bearing URLs into commands, files, screenshots or reports.

```powershell
psql --version
pg_isready -q
$LASTEXITCODE
psql -X -v ON_ERROR_STOP=1 -c "BEGIN READ ONLY; SHOW server_version; SELECT name, default_version, installed_version FROM pg_available_extensions WHERE name IN ('vector', 'btree_gist') ORDER BY name; ROLLBACK;"
```

Confirm the connection target before running the checks. A readiness result of zero confirms that a server accepts connections. The catalog query confirms the server version and extension availability for the connected instance. A null `installed_version` means the extension has not been activated in that database. The query does not install or enable extensions. [PostgreSQL readiness probe](https://www.postgresql.org/docs/17/app-pg-isready.html) · [Extension availability catalog](https://www.postgresql.org/docs/17/view-pg-available-extensions.html)

## Verified extension baseline

- The earlier local readiness check found the PostgreSQL 17 service accepting connections and the client reported **17.12**.
- The verified catalog results supplied for the target database show **`vector` 1.0.0 installed** and **`btree_gist` 1.7 available, not enabled**. The root installation script name observed in the earlier filesystem check did not establish the available catalog version.

## Bootstrap procedure for a future authorized run

Use a newly prepared, dedicated PostgreSQL 17+ FaceAccess database with a separate administrative database owner. The database bootstrap revokes PUBLIC CONNECT and TEMPORARY and removes PUBLIC access to the `public` schema. Review these changes before running on an existing instance. Run the bootstrap using an authorized cluster superuser to avoid the automatic administrative membership that PostgreSQL grants to a non-superuser role creator. Keep that identity separate from migrations and application traffic. Hold application login provisioning until both scripts succeed.

Configure an approved libpq service profile for the intended database and connect as its authorized bootstrap administrator. Replace the example database value below with the actual name. The scripts check it against the connected database and reject system databases.

```powershell
psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/01_create_roles.sql
# Check that the first invocation succeeded before proceeding.
psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/02_database_privileges.sql
```

Run the first script once per cluster. Role name collisions abort its transaction. Run the second once per target database before adding login memberships. A failed second script rolls back its database changes, leaving the separately committed cluster roles available for an authorized retry. The second script intentionally rejects existing FaceAccess schemas and unexpected role memberships. Both scripts passed on a [disposable PostgreSQL 17.12 cluster](../tests/database/README.md#verified-run). Extension provisioning, login identities, production RLS policies and named grants remain deployment work.

## Provision and run migrations

1. In the authorized **bootstrap superuser** connection profile, provision the pinned extensions. The script can be rerun on a matching installation. It aborts on version or schema drift and rolls back any new installations from that run.

   ```powershell
   psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/03_provision_extensions.sql
   ```

2. Before applying `0007`, run the dedicated routine-owner bootstrap once per cluster as the bootstrap superuser, after the database privilege bootstrap. Role collisions abort the transaction. For an upgrade, verify the role and membership in the privilege matrix before retrying a deployment.

   ```powershell
   psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/04_provisioning_routine_owner.sql
   ```

3. Before applying `0008`, run the separate enrollment routine-owner bootstrap once per cluster as the bootstrap superuser. The trusted DDL owner receives SET-only membership in the new owners, and role collisions abort the transaction.

   ```powershell
   psql -X -v faceaccess_database=faceaccess_example -f database/bootstrap/05_initial_admin_enrollment_owners.sql
   ```

4. For an authorized isolated Step 43 cluster, run the activation bootstrap with the bootstrap superuser. This creates the empty private schema and non-login identities without giving the migration owner database CREATE privileges. Do not apply this procedure to the existing or production database.

   ```powershell
   psql -X -v faceaccess_database=faceaccess_role_test -f database/bootstrap/06_initial_admin_activation_roles.sql
   ```

5. For an authorized isolated Step 44 target using the manifest through 0011, apply `database/bootstrap/07_administrator_login_roles.sql` with the bootstrap superuser and the verified disposable database as `faceaccess_database`. This adds separate NOLOGIN password, MFA and session principals. Login memberships are fixture-only. Migration 0011 requires no new bootstrap or permissions.

6. For an authorized isolated Step 45 target, also apply `database/bootstrap/08_role_administration_roles.sql` with the bootstrap superuser and the verified disposable database as `faceaccess_database`. This creates the `faceaccess_role_admin` and separate non-login routine-owner principals required by 0012. Only a disposable fixture may receive login membership at this stage.

7. For an authorized isolated Step 46 target, also apply `database/bootstrap/09_user_management_roles.sql` with the bootstrap superuser and the verified disposable database as `faceaccess_database`. Only a disposable fixture may receive user-management login membership at this stage.
8. For an authorized isolated Step 48 target, apply `database/bootstrap/10_facility_management_roles.sql` using the same target check before applying 0014. Use a distinct facilities worker login in the disposable fixture.
9. For an authorized isolated Step 49 target, apply `database/bootstrap/11_subscription_management_roles.sql` before applying 0015. Give the disposable subscription worker a distinct login.
10. For an authorized isolated Step 50 target, apply `database/bootstrap/12_permission_management_roles.sql` before applying 0016. Give the disposable permission worker a distinct login.

8. Switch to the distinct **migration login** connection profile. That login needs CONNECT through `faceaccess_migration` and a SET path through it to `faceaccess_owner`, per the [privilege matrix](PrivilegeMatrix.md). Run with PowerShell 7 and PostgreSQL 17+ client tools. If `psql` is off PATH, pass its executable path with `-Psql`.

   ```powershell
   pwsh -NoProfile -File database/Invoke-Migrations.ps1 -Database faceaccess_example
   ```

   Align the connection profile host and port with the intended target. `-Database` selects the database explicitly. The runner uses noninteractive authentication and rejects a superuser session. `0001` verifies `vector` 1.0.0 and `btree_gist` 1.7 in `public`. The migration login does not install extensions.

Only files listed in [manifest.json](migrations/manifest.json) execute. The runner holds a database-local transaction advisory lock shared with extension provisioning. It verifies the recorded version, filename and SHA-256 checksum prefix, applies pending SQL and records history in `faceaccess.schema_migrations` under the schema owner. Any failure rolls back the whole pending batch and its history writes. A rerun with an unchanged, fully applied manifest has no pending work. On suspected drift, reconcile against the deployed revision before retrying. Treat migration SQL as reviewed owner-level code. Keep it transactional, with schema-qualified objects and no transaction control or psql meta-commands. [PostgreSQL advisory locks](https://www.postgresql.org/docs/17/explicit-locking.html#ADVISORY-LOCKS) · [Extension installation](https://www.postgresql.org/docs/17/sql-createextension.html)

`0002` creates the seven tenant identity and session tables. The migration leaves service schema, table, sequence and routine privileges closed. The [reusable integration suite](../tests/database/README.md#migration-0002-integration-test) covers this migration on an isolated cluster.

`0003` adds the seven facilities and entitlement tables. PostgreSQL rejects overlaps between non-revoked terms for the same tenant, user and plan. Adjacent half-open terms are permitted and a null end is unbounded. Permission ownership is either a user or a plan. Overnight schedules are allowed. The authorization service remains responsible for interpreting hours in the location's time zone and evaluating current access. See the [isolated test results](../tests/database/README.md#migration-0003-integration-test). [PostgreSQL range constraints](https://www.postgresql.org/docs/17/rangetypes.html#RANGETYPES-CONSTRAINT)

`0004` adds six biometric and history tables. Templates use required nonempty binary ciphertext storage, a key reference and version metadata. The application must encrypt and authenticate the envelope, evaluate current consent, verify a command's proof against its subject and revalidate authorization at dispatch. The database enforces same-tenant, same-subject consent and same-point references, and preserves history by clearing only the nullable references being erased. [Isolated test results](../tests/database/README.md#migration-0004-integration-test)

`0005` completes the 23 application tables with channel preferences, delivery jobs and provider receipts. Each channel has its own consent per event. Jobs retain the enqueue-time revision, and the worker must recheck current consent and contact eligibility before sending. The schema enforces tenant and source relationships, timestamps, delivery and retry metadata, and deduplication. Active jobs must be cancelled before their recipients or sources are purged. Provider integration and service grants remain pending. [Isolated test results](../tests/database/README.md#migration-0005-integration-test)

`0006` enables and forces RLS on all 23 tables. Its restrictive tenant policy filters rows for reads and checks writes. The private context initializer binds a validated tenant ID to the current primary-database transaction. The policy rejects missing, malformed, out-of-range and stale context. Only separately reviewed later migrations can introduce operation-specific permissive policies and expose business routines. [Non-superuser isolation tests](../tests/database/README.md#migration-0006-integration-test)

## Organization provisioning (0007)

Only the provisioning service login may execute the reviewed onboarding routine. Use a parameterized call in a fresh, dedicated transaction after authenticating and authorizing the platform operator (including production administrative MFA) and assigning a request UUID.

```sql
SELECT organization_id, administrator_user_id
FROM faceaccess_api.provision_organization(
    $1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::uuid
);
```

Bind organization name, slug, address, administrator first name, last name, username and request UUID in that order. The routine trims input, lowercases the slug and username, requires nonempty bounded identity fields and validates a slug composed of ASCII letters/digits with optional separating hyphens. A duplicate normalized slug fails with a unique-constraint violation. The caller must reconcile a lost commit response through an authorized platform workflow before retrying. On any failure, the entire onboarding write is rolled back; identity sequences may have gaps.

The routine creates one organization, four protected system roles and their initial grants. Administrator receives all 13 approved capability codes. Receptionist/Operator initially receives only `view_access_logs`; Authorized User and Visitor receive no administrative capabilities. Further operator delegation remains subject to O11. The administrator identity starts inactive, with no credential, session or refresh token. The authentication service must perform independently authorized credential/MFA enrollment and activation in later migrations. A successful onboarding audit records the request UUID and database login. The provisioning service must correlate that request with the verified platform operator and record failures in its protected operational audit path.

The routine preallocates the organization ID before initializing tenant context, so every insert is covered by the restrictive RLS boundary. Migration 0008 adds the explicit initial administrator ID to future provisioning audit receipts and allows the provisioning service to authorize initial password enrollment. See the [privilege matrix](PrivilegeMatrix.md#effective-provisioning-privileges-after-0007) and [isolated integration results](../tests/database/README.md#migration-0007-integration-test).

## Initial administrator password enrollment (0008)

The database uses two separately restricted service identities and transactions:

1. Following independent platform operator authentication, authorization and required production MFA, the provisioning service generates a fresh random approval UUID and authorizes the intended initial administrator. Bind the organization ID, initial administrator user ID, original provisioning request UUID and new approval UUID.

   ```sql
   SELECT faceaccess_api.authorize_initial_admin_enrollment(
       $1::bigint, $2::bigint, $3::uuid, $4::uuid
   );
   ```

2. After the approval commits, the authentication service independently verifies the intended administrator through the trusted identity-verification flow and binds the verified subject to the internal approval. Generate the password hash using an approved Argon2id library and a unique random salt. Bind the same four identifiers and the encoded password hash in a fresh READ COMMITTED transaction using the authentication login.

   ```sql
   SELECT faceaccess_api.enroll_initial_admin_password(
       $1::bigint, $2::bigint, $3::uuid, $4::uuid, $5::text
   );
   ```

Both routines enforce the original protected administrator identity, active organization, inactive and undeleted sole initial user, exact original provisioning receipt and fresh tenant context. New provisioning receipts explicitly identify the user. For a 0007 legacy receipt, the organization, protected role, sole user and original success audit must have the same transaction creation timestamp. Ambiguous or missing evidence fails closed. Creation timestamps are server-owned and must never be supplied or rewritten by ordinary application user-management routines.

The most recent approval must match the original tenant, user and provisioning request and be less than ten minutes old when revalidated. Reissuing a fresh approval supersedes earlier approvals. Globally unique approval UUIDs and a single successful enrollment per organization prevent replay. Existing credentials of any type, including revoked rows, prevent initial password enrollment. The common transaction lock serializes simultaneous requests, and the password INSERT and success audit commit together. Failures roll back both, allowing a safe retry while authorization remains valid. Lost commit responses require reconciliation; never convert a duplicate into credential replacement.

The accepted PHC envelope uses Argon2id version 19, a 16-byte salt and 32-byte digest with canonical unpadded base64. Initial implementation bounds are memory 19–256 MiB (19456–262144 KiB), iterations 2–10 and parallelism 1–8. These bounds are provisional under O10 and require production benchmarking. The database validates the envelope and costs. The trusted application must hash and verify passwords with its password hashing library, enforce password policy and ensure unique random salts. Use parameterized calls, suppress bind-parameter and credential logging, restrict database logs, and never publish hashes or raw authentication data. See [OWASP password storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

The two audit events contain only tenant/subject, correlation UUIDs, timestamps and the trusted database login. The approval UUID is an internal correlation identifier; keep the application identity challenge separate, short-lived, single-use and bound to the same subject and purpose. The approved production platform operator proof, secure challenge transport/storage and verification, factor enrollment, activation, recovery, rate limits and session issuance are still required. The database enrollment routine leaves the administrator inactive and issues no session, MFA factor, recovery code or refresh token. Privileged access remains unavailable until the approved MFA and activation workflow is implemented and tested.

See the [effective privileges](PrivilegeMatrix.md#effective-initial-administrator-enrollment-privileges-after-0008) and [isolated integration results](../tests/database/README.md#migration-0008-integration-test).

## Initial administrator activation (0009)

Management approved 0009 for development and isolated testing. Run it through the [disposable test harness](../tests/database/README.md#planned-migration-0009-activation-acceptance). The [specification](../docs/Step43ActivationSpecification.md) and [privilege matrix](PrivilegeMatrix.md#0009-activation-privilege-specification-pending-implementation-approval) define the approval, original password and pending TOTP flow. The application entry points are isolated worker modules. FastAPI exposes no activation route or session endpoint.

Use three separately authenticated primary database connections and the worker's named routine grants. Bind all arguments, avoid bind or row data in logs, and reconcile any uncertain transaction by exact known flow via the platform authority. Production deployments require independent identity proof, approved real KMS, shared admission, clock health, protected delivery and workload-isolation validation. Never add production login memberships for these activation roles under the Step 43 approval.

## Isolated tenant role administration (0012)

The administrator HTTPS factory accepts an optional private `administration` worker client. Construct it with a separately authenticated `faceaccess_role_admin` fixture login and the existing shared admission coordinator; it receives no custody or password-proof channel. Run the [focused harness](../tests/database/README.md#step-451-tenant-role-administration-smoke-check) for an example supervisor using a disposable cluster. Normal API entry points and previous login-only factory callers do not enable these role routes. Each protected POST uses the existing trusted origin and CSRF header, JSON body with `organization`, and Step 44 Bearer access token. The gateway obtains user/session/expiry from the token and the database rechecks current authorization under the tenant lock.

| POST path | Additional body fields |
|---|---|
| `/admin/roles/list` | `after` (optional cursor, default 0); returns at most three role projections with `next_after` if another page can be requested |
| `/admin/roles/user` | `user_id` (eligible existing subordinate); returns user and role IDs |
| `/admin/roles/create` | `request_id`, `proposed` |
| `/admin/roles/update` | `request_id`, `role_id`, `expected`, `proposed` |
| `/admin/roles/delete` | `request_id`, `role_id`, `expected` |
| `/admin/roles/assign` | `request_id`, `user_id`, `expected_role_id`, `role_id` |

Role specifications contain `name`, nullable `description` and `capabilities` (an array of codes). For edits/deletion use the prior role specification from the authorized list, excluding `role_id` and `system`. Capability array ordering does not affect equality. Mutations require distinct nonzero correlation UUIDs and a live original Administrator with MFA newer than five minutes. A committed change returns `target_id` (role ID, or user ID for assignment). Denials use generic responses. In cases of uncertain commit, read current authorized state before making another mutation. See the [privilege matrix](PrivilegeMatrix.md#0012-tenant-role-administration-privileges) and [approved design](../docs/DECISIONS.md#step-45-implementation-design) for the detailed delegation, protection and audit contracts. The [consolidated 45.2 suite](../tests/database/README.md#step-452-consolidated-tenant-role-administration-acceptance) passed on the isolated profile; management completion approval and production enablement remain pending.

## Isolated tenant user management (0013)

Use a separate `faceaccess_user_admin` fixture login over a trusted connection to the disposable primary. Each call takes the common 0012 binding first (`organization_id bigint`, `session_id bigint`, `actor_user_id bigint`, gateway-verified JWT expiry as epoch seconds `bigint`). The authorized backend verifies the signature and passes that binding privately. Every call starts a fresh READ COMMITTED transaction and commits before returning data to the caller. The database validates live authority and tenant scope.

| `faceaccess_api` routine | Additional parameters in order | Successful result |
|---|---|---|
| `admin_user_create` | request UUID, role bigint, first name text, last name text, username text | Minimal profile JSONB |
| `admin_user_list` | after user ID bigint (0 for first page), active boolean (NULL defaults to active), literal prefix text (NULL for unfiltered) | JSONB `users` with at most 50 profiles and nullable `next_after` |
| `admin_user_get` | user bigint | Minimal undeleted profile JSONB |
| `admin_user_profile` | request UUID, user bigint, expected updated_at timestamptz, first name text, last name text, username text | Updated profile JSONB |
| `admin_user_lifecycle` | request UUID, operation text (`SUSPEND`, `REACTIVATE`, `SOFT_DELETE`), user bigint, expected updated_at timestamptz, expected active boolean | Updated profile or JSONB deletion confirmation |
| `admin_user_contact_write` | request UUID, user bigint, expected updated_at timestamptz, channel text (`EMAIL`, `WHATSAPP`), envelope bytea (NULL removes) | Updated profile JSONB |
| `admin_user_contact_read` | request UUID, user bigint, channel text | One row with envelope bytea and verified_at timestamptz, each nullable |

Expected denials return SQL NULL or zero rows for contact reads. Mutations and exact contact reads require a nonzero correlation UUID and fresh MFA. Use 0012 `admin_role_change` for assignments. The isolated contact provider encrypts and authenticates contacts with a dedicated secret key and the user/channel-bound AAD. The DB validates framing and clears verification, preference consent and affected claims when a destination changes. No verification setter is available. See the [implementation design](../docs/DECISIONS.md#step-46-implementation-design), [privilege matrix](PrivilegeMatrix.md#0013-tenant-user-management-privileges) and [focused checks](../tests/database/README.md#step-461-tenant-user-management-smoke-check).

The consolidated Step 46.2 suite verifies these contracts through authenticated database connections and reuses the 46.1 smoke evidence. [Consolidated database acceptance](../tests/database/README.md#step-462-consolidated-tenant-user-management-acceptance)

### Isolated HTTPS integration

Step 47.1 uses the existing `create_administrator_app` entry point. Supply the private `user_management` client with `USER_ADMIN_RESPONSE_LIMIT` and the scoped `user_admin` worker launched through `run_login_worker`. Its pool uses a dedicated fixture login in the existing `faceaccess_user_admin` role and executes only the seven routines above. Grant the worker its own admission and contact key channels. Keep the existing `administration` client for Step 45 role assignment.

The separate local contact key provider receives a dedicated AES-256 key and key reference. It seals or authenticates the existing versioned envelope outside SQL transactions. The browser receives contact presence and verification flags. The isolated email validator accepts ASCII dot-atom local parts and DNS labels, preserves local-part case and lowercases the domain. WhatsApp uses canonical E.164. The protected read receipt records successful database authorization to release ciphertext to the worker. A later key failure still returns a redacted temporary failure to the browser. Real contact proof, production key custody and deployment remain pending. [Step 47 contracts](../docs/DECISIONS.md#step-47-implementation-design)

Step 47.2 verified these endpoints against the existing database role grants and migration history. A key-service outage returns a temporary failure for reads of stored ciphertext and for writes that require encryption. An explicit null removal remains available. An unavailable database or user worker returns a temporary failure. Use authorized current-state reads to reconcile an uncertain write after recovery. [Consolidated API acceptance](../tests/database/README.md#step-472-consolidated-tenant-user-management-api-acceptance)

## Isolated tenant facilities management (0014)

Connect the optional `facility_management` private client to `run_login_worker("facility_admin", ...)` with its own authenticated database pool and admission channel. Use the existing bounded roster response limit for the client. Install `backend/requirements-activation.txt` for the portable IANA data fallback. Use the two fixed routines in `faceaccess_api` with the common tenant, session, actor and JWT-expiry binding first.

| Routine | Additional parameters in order |
|---|---|
| `admin_facility_read` | Resource kind, nullable target ID, nullable cursor, nullable literal prefix, nullable effective activity filter, nullable parent ID |
| `admin_facility_change` | Resource kind, operation, request UUID, nullable target ID, nullable expected timestamp, nullable parent ID, nullable name, nullable address or description, nullable IANA time-zone name, nullable access-point type |

Resource kinds are `location`, `zone` and `access_point`. A read with a target ID returns one facility record. A read with cursor 0 or higher returns a page. Write operations are `create`, `update` and `deactivate`. The HTTP models and worker supply only fields relevant to the operation. Authorized calls commit results before returning them. Restricted routines return SQL NULL on business denial. Delete, reactivation, reparenting, device enrollment and physical command dispatch have no facility endpoints. [API and transaction contracts](../docs/DECISIONS.md#step-48-implementation-design)

The consolidated API run observed real tenant-lock ordering and verified rollback, safe retry and redacted temporary failures during a disposable database stop/restart and worker channel loss. Reconcile current state using an authorized read when the outcome of a write is uncertain. [Step 48.2 evidence](../tests/database/README.md#step-482-consolidated-tenant-facilities-api-acceptance)

## Isolated tenant access plans and subscriptions (0015)

Supply the optional `subscription_management` private client to the existing administrator app. Start `run_login_worker("subscription_admin", ...)` with its own authenticated database pool and admission channel. Use the established bounded admin page response limit. The worker can call only the following routines. They take the common tenant, session, actor and JWT-expiry binding before the listed parameters.

| Routine | Additional parameters in order |
|---|---|
| `admin_entitlement_read` | Kind (`access_plan` or `user_access_plan`), target ID, cursor, prefix, active filter, user filter, plan filter, derived-state filter |
| `admin_access_plan_change` | Operation (`create`, `update` or `retire`), request UUID, plan ID, expected revision, name, description, duration days, decimal price string, currency code |
| `admin_subscription_change` | Operation (`create`, `renew`, `suspend` or `revoke`), request UUID, term ID, expected revision, user ID, plan ID, start, end, explicit open-term closure flag |

The worker supplies nulls for unused fields. Reads return an exact record or an ID-ordered page. Completed writes return a record; denied routines return SQL NULL. Calculate finite terms from elapsed UTC days for fixed-duration plans. Reads derive expiry from the half-open interval and preserve stored status. Renewal appends terms, retaining historical references and using the existing overlap constraint for non-revoked terms. After an uncertain response, read current authorized state before retrying a mutation. [API and period contracts](../docs/DECISIONS.md#step-49-implementation-design)

Consolidated acceptance verified the half-open validity boundaries, rejection of conflicting assignments and stale renewals, protected audit rollback and redacted temporary failures. [Step 49.2 evidence](../tests/database/README.md#step-492-consolidated-access-plans-and-subscriptions-api-acceptance)

## Isolated tenant permission management (0016)

Supply the optional `permission_management` private client to the administrator app and launch `run_login_worker("permission_admin", ...)` with its own authenticated database pool and admission channel. Use the existing bounded administrator page response limit. The two API routines take the common tenant, session, actor and JWT-expiry binding first.

| Routine | Additional parameters in order |
|---|---|
| `admin_permission_read` | Target ID, cursor, zone ID, user ID, plan ID, stored status, derived period state |
| `admin_permission_change` | Operation, request UUID, permission ID, expected revision, zone ID, user ID, plan ID, absolute start/end and local daily start/end |

Unused arguments are null. The routes expose one record or a bounded page and return generic denials for inaccessible or stale records. Creation and update require all four validity fields. Use explicit null bounds for an unbounded period or an all-day schedule. Daily times accept `HH:MM` or `HH:MM:SS[.ffffff]`, without an offset. The internal permission evaluator is available to the routine owner for isolated verification. It covers the permission component only. A later entry path must check the point, device, proof and dispatch authorization under the tenant lock. [API, eligibility and cancellation contracts](../docs/DECISIONS.md#step-50-implementation-design)

Consolidated acceptance verified stale-write rejection, permission and subscription boundaries, historical cancellation scope, atomic audit rollback, and redacted temporary errors during database restart and worker channel loss. Reconcile current state by authorized read after an uncertain write. [Step 50.2 evidence](../tests/database/README.md#step-502-consolidated-access-permissions-and-schedules-api-acceptance)

## Isolated tenant device management (0017)

Apply bootstrap `13_device_management_roles.sql` before 0017 on the authorized isolated target. Use separate environment-specific database logins for the `faceaccess_device_admin` and `faceaccess_device_identity` worker roles. The isolated administrator app takes the device administration worker over its private channel. Run the separate loopback `create_device_server` with the identity worker channel, independently supplied server certificate and key, and a dedicated client CA trust anchor. The device generates and retains its key. Use a CA-signed URI SAN in the form `urn:faceaccess:device:<organization_id>:<device_id>`. The protected provisioning handoff supplies the exact leaf SHA-256 fingerprint to the administrator and transfers the issued enrollment secret to the device. Keep keys and raw secrets out of persistent application storage and telemetry.

Authorize enrollment only from an uncredentialed active registration. Check status through the authenticated admin read after an uncertain outcome, and use a new request UUID and current revision for a fresh authorization if the device is still uncredentialed. See the [procedure and API contracts](../docs/DECISIONS.md#step-51-implementation-design) and [disposable harness](../tests/database/README.md#step-511-device-lifecycle-and-enrollment-smoke-check).

Consolidated acceptance verified committed races, revocation on an existing mutual TLS connection, destination-controller and originating-device cancellation, safety/history preservation, audit rollback and database or worker recovery behavior. [Step 51.2 evidence](../tests/database/README.md#step-512-consolidated-device-management-acceptance)

## Isolated biometric consent and templates (0018)

Apply bootstrap `14_biometric_management_roles.sql` before 0018 on the authorized isolated target. Supply distinct logins to the subject evidence provider, consent worker and biometric administration worker. Compose the separate subject HTTPS app with the provider's resolve-only channel and the consent worker. Keep the local provider's authentication and confirmation channel private. Mount biometric administration in the isolated administrator app only with its scoped worker. Provide a fresh isolated key to the separate biometric custody process. Its channel accepts a synthetic fixture selector and bound metadata and returns only ciphertext and a key reference to the authorized worker. The normal health app and production deployment remain outside the isolated composition.

Use subject evidence once. On an uncertain outcome reconcile by reading consent and template metadata through an authorized administrator. For a new attempt, require fresh explicit confirmation or a fresh template request UUID as applicable. Review the [routine and API contracts](../docs/DECISIONS.md#step-52-implementation-design) and [disposable harness](../tests/database/README.md#step-521-biometric-consent-and-template-smoke-check).

Consolidated acceptance verified subject, consent and template boundaries, live MFA and capability checks after lock waits, committed withdrawal and deletion races, scoped cancellation and failure recovery. After an uncertain operation, reconcile through authorized metadata reads before deciding whether to retry. [Step 52.2 evidence](../tests/database/README.md#step-522-consolidated-biometric-consent-and-template-acceptance)

## Isolated terminal password authentication (0019)

Apply bootstrap `15_terminal_password_roles.sql` before 0019 on an authorized isolated target. Give the subject evidence provider, credential lifecycle worker, terminal verifier and proof consumer distinct environment-specific database logins. Assemble the local subject HTTPS app with the provider's resolve-only channel and setup worker. Enable `/device/password/verify` on the isolated Step 51 listener by supplying the terminal verifier. Keep the proof-consumer channel private and supply the verified terminal context and original request binding.

Enrollment is initial-only for synthetic Visitor accounts. A proof receipt confirms credential authentication under its original binding. Later entry authorization and dispatch retain separate transactional checks and acceptance. [Step 53 design](../docs/DECISIONS.md#step-53-implementation-design) [Focused harness](../tests/database/README.md#step-531-terminal-password-smoke-check)

Consolidated acceptance covered bound enrollment evidence, shared resource admission, verified-device cooldown, proof deadlines during lock waits, one-winner consumption, and database or worker recovery. A retry uses a fresh request UUID after a failed or uncertain terminal attempt. No terminal authentication routine creates an access decision, session or gate command. [Step 53.2 evidence](../tests/database/README.md#step-532-consolidated-terminal-password-acceptance)

## Isolated terminal access decisions (0020)

Apply bootstrap `16_access_decision_roles.sql` before 0020 on an authorized isolated target. Use a distinct database login and private worker channel for `faceaccess_access_decision`. Supply the worker to the isolated Step 51 listener to expose `POST /device/access/authorize`. Only verified transport supplies organization, terminal and certificate binding. The request carries the Step 53 attempt UUID and its original request UUID. Retain the proof-only consumer separately for the isolated Step 53 harness.

The authorization worker claims the proof, evaluates current eligibility and records the decision and protected audit in one transaction. Reconcile uncertain results through appropriately authorized evidence. Use a fresh proof for a new attempt when commit is uncertain. [Design](../docs/DECISIONS.md#step-54-implementation-design) [Focused harness](../tests/database/README.md#step-541-terminal-access-decision-smoke-check)

Consolidated isolated acceptance verified proof binding, eligibility and time boundaries, tenant-lock ordering, exactly one decision per concurrent proof, audit rollback and recovery after PostgreSQL or authorization worker loss. The recovery fixture confirmed the proof was unconsumed before retrying it. [Step 54.2 evidence](../tests/database/README.md#step-542-consolidated-terminal-access-decision-acceptance)

## Isolated administrator history (0021)

Apply bootstrap `17_history_reader_roles.sql` before migration 0021 on an approved disposable target. Give the history worker a distinct login inheriting only `faceaccess_history_reader`. Supply its private client to the isolated administrator application with `history=` and a 64 KiB worker response limit. Each route uses the current session and its own view capability. Bounds are 4 KiB per request, 31 days per query, 50 rows per page, a one-second database lock timeout and a two-second worker statement timeout. [Design](../docs/DECISIONS.md#step-55-implementation-design) [Focused checks](../tests/database/README.md#step-551-administrator-history-smoke-check)

Consolidated isolated acceptance verified both keyset indexes under forced RLS, exact MFA expiry during an advisory lock wait, one-second lock and two-second statement timeout behavior, protected receipt rollback, PostgreSQL restart and worker replacement. Production release remains separately gated. [Step 55.2 evidence](../tests/database/README.md#step-552-consolidated-administrator-history-acceptance)

## Isolated administrator access statistics (0022)

Apply bootstrap `18_access_statistics_owner.sql` before migration 0022 on an approved disposable target. Pass the existing private Step 55 history client as `access_statistics=` to the isolated administrator app. The shared worker retains its existing connection pool, admission control, and 64 KiB response bound. The new routine uses live administrator authorization with `view_access_logs`, applies local date filters to `access_log` and appends a protected read receipt. [Step 56 contracts](../docs/DECISIONS.md#step-56-implementation-design) [Focused checks](../tests/database/README.md#step-561-access-statistics-smoke-check)

Consolidated isolated acceptance verified use of the existing tenant/time and tenant/point/time indexes, consistent aggregates during a concurrent insert, MFA expiry during an observed tenant lock wait, rollback and recovery after database and worker loss. The measurements used synthetic decision records. Production sizing and release remain separate. [Step 56.2 evidence](../tests/database/README.md#step-562-consolidated-access-statistics-acceptance)

## Isolated subject facial enrollment (0023)

Apply bootstrap `19_facial_enrollment_roles.sql` before migration 0023 on an approved disposable target. Use distinct restricted logins for `EnrollmentSubjectProvider` with authority `face_enrollment_evidence` and `run_facial_enrollment` with authority `face_enrollment`. Compose `create_subject_enrollment_app` with the private enrollment worker channel. The worker receives a resolve-only subject channel, a capture-only custody channel with a disposable key and trusted synthetic frame factories. The existing Step 52 consent app and administrator routes retain their separate providers and grants.

The subject confirms an enrollment intent against current consent, then submits the returned evidence and request UUIDs with the exact consent ID to `POST /biometrics/templates/enroll`. The worker preflights eligibility before capture, rechecks the provider before persistence, and writes only the authenticated ciphertext and a protected success receipt. After an uncertain commit, use the original request UUID to find the protected success receipt and compare its target with authorized template metadata. A committed receipt consumes the original evidence even when the client loses the response or a later lifecycle operation removes the template. Reconcile before asking for fresh evidence. [Consolidated acceptance](../tests/database/README.md#step-583-consolidated-facial-enrollment-acceptance)

## Isolated facial recognition reads (0024)

Apply bootstrap `20_facial_recognition_roles.sql` before migration 0024 on a disposable target. Give the `RecognitionReader` an independently authenticated recognition-reader database connection and a peer from the existing verified TLS transport. The snapshot returns `READY` with templates and a snapshot digest, `CAPACITY` without templates on overflow, or no result when eligibility cannot be verified. Revalidation accepts only the original snapshot digest and returns a Boolean. The custodial process has a separate private channel and a disposable key map scoped by tenant and key reference. Its only operation returns an internal matching outcome. [Focused reader checks](../tests/database/README.md#step-591-recognition-reader-and-custody-smoke-check)

The `isolated_recognition` composition accepts a trusted synthetic baseline, a turn fixture that receives the private prompt, and a recenter fixture. Supply restricted reader connection options and disposable tenant keys. Its unchanged `recognize(peer, cancel)` entry point consumes a verified `DevicePeer` from the existing TLS transport. The reader uses a fresh transaction for each phase and caps SQL time at the smaller of two seconds and its remaining attempt budget. The capture worker must return a current challenge pass before matching. Each scored result is held until the final transaction confirms the full snapshot. An interrupted worker is reaped and its pipe discarded before the slot is released. [Step 60.1 focused checks](../tests/database/README.md#step-601-focused-isolated-head-turn-checks)

## Isolated biometric access decisions (0025)

Apply bootstrap `21_biometric_authorization_roles.sql` before migration 0025 on a disposable database. The synthetic composition opts in by taking separate `authorization_db_options` for the execute-only worker, while the reader and custody retain their roles. The private bound handoff contains the verified camera and point, winner and consent references, candidate-set digest and original deadline. The worker uses one authenticated transaction to revalidate, record and consume the attempt. Recognition-only composition still returns an internal match when the authorization worker is absent. The biometric worker exposes no retry or grant-retrieval endpoint. If a commit response is lost, use the protected receipt for authorized operational correlation. The original attempt cannot release another decision. [Focused checks](../tests/database/README.md#step-611-focused-biometric-authorization)

## Isolated gate command management (0026)

Apply bootstrap `22_gate_command_roles.sql` before migration 0026 on a disposable database. The worker assembly can set `simulated_commands=True` on the isolated password access decision worker or the synthetic biometric composition. Startup defaults to decision-only authorization. HTTP and recognition decision responses keep their existing shape.

The separate simulator database identity can call `acknowledge_simulated_open` using the verified TLS controller identity and exact command UUID. Repeating that call can return the recorded status. It cannot create a replacement or alter a terminal command. Use the audit correlation and recorded status after an uncertain commit. The routine does not communicate with hardware or create `gate_event` records. [Expiry and transaction contract](../docs/DECISIONS.md#step-62-proposed-design)

## Isolated manual gate override (0027)

Apply bootstrap `23_manual_gate_roles.sql` before migration 0027 on a disposable database. Compose the administrator app with a private `manual_gate` client to expose `POST /admin/gate-commands/manual`. The request contains `organization`, `access_point_id`, `request_id`, `operation` and `reason`. Current operator authority and fresh MFA are checked in the database. Use the same request UUID and authorization binding to reconcile a lost response. The protected receipt provides the original command ID, status and deadline while the session remains authorized.

The separate simulator login acknowledges a manual command by verified controller identity and command UUID. It does not contact hardware or create physical events. Automatic decision-only and simulated-command compositions keep their existing options. [Step 63 contract](../docs/DECISIONS.md#step-63-proposed-design)

## Isolated gate outcome simulation (0028)

Apply bootstrap `24_gate_outcome_roles.sql` before migration 0028. Use the private `gate_outcome` authority with one serialized `GateSimulation` per verified controller and point, a monotonic clock and synthetic observations. The existing simulator roles acknowledge first. Only a fresh start receipt allows the model to begin. Completion atomically records terminal state, the simulated event and a protected audit receipt. Preserve the same command, start and event IDs for outcome reconciliation. The five-second reporting window starts at acknowledgement. The model does not dispatch hardware, update live point state or send notifications. [Step 64 design](../docs/DECISIONS.md#step-64-proposed-design)

## Isolated gate history (0029)

Apply bootstrap `25_gate_history_roles.sql` before migration 0029. Compose the isolated administrator application with the dedicated private `gate_history` worker. Both endpoints accept a half-open UTC range of at most 31 days. Use the returned opaque UUID with the original endpoint and filters to fetch the next page. The underlying protected read receipt preserves the cursor across service restarts. Each page requires current `view_access_logs` and MFA age below five minutes. [Step 65 design](../docs/DECISIONS.md#step-65-proposed-design)

## Isolated notification preferences and delivery (0030–0031)

Apply bootstrap 26 before 0030 and bootstrap 27 before 0031 on a disposable target. The browser subject preference composition, scoped notification workers, loopback SMTP sink and WhatsApp API fixture are exercised by the documented harness. Tenant-enabled channels and local route configuration are explicit inputs. External transport remains disabled. [Test commands and evidence](../tests/database/README.md#step-76-notification-delivery-acceptance)

## Isolated subscription reminders (0032)

The trusted delivery composition may supply reminder_leads as a tenant-to-whole-hours mapping when starting the existing worker. Each configured tenant must have its own route entry. Missing entries use 24 hours. Changing the mapping requires a coordinated worker restart so concurrent workers on a tenant use identical settings. The poller and 24-hour catch-up remain in place. Test with the disposable migration 0032 profile.

The isolated notification worker accepts a trusted locales mapping keyed by configured tenant. Catalog v1 provides en_US and fr_FR. Keep the catalog and locale fixed for a safe retry. Drain pending and retry jobs in the existing locale, then stop the workers before changing locale configuration. The isolated simulation launcher applies 0032; the separately authorized physical pilot retains its existing profile.
