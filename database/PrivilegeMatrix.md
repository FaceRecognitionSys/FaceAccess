# FaceAccess database privilege matrix

This matrix implements the bootstrap boundary from [DatabaseSchema.md §3](../docs/DatabaseSchema.md#3-tenant-aware-keys-and-row-level-security). The [bootstrap scripts](bootstrap/) establish roles and a locked-down database namespace. Migrations through `0006` create the application tables and establish forced RLS while preserving that restricted service ACL. Migration `0007` grants the provisioning service a single onboarding routine. Migration `0008` adds independent enrollment approval and initial password storage.

## Effective privileges after bootstrap

| Role | Database privileges | Schema and object privileges | Role membership |
|---|---|---|---|
| `faceaccess_owner` | None granted | Owns `faceaccess` and `faceaccess_api`. Owns future application tables and sequences. Can use `public` for existing extensions during DDL. | None |
| `faceaccess_migration` | CONNECT | No direct schema or object grants. Runs application DDL with an explicit, transaction-scoped `SET LOCAL ROLE faceaccess_owner`. | Owner with SET only |
| `faceaccess_runtime` | CONNECT | No schema or object grants | None |
| `faceaccess_authentication` | CONNECT | No schema or object grants | None |
| `faceaccess_provisioning` | CONNECT | No schema or object grants | None |
| `faceaccess_notification` | CONNECT | No schema or object grants | None |
| `faceaccess_retention` | CONNECT | No schema or object grants | None |
| PUBLIC | No CONNECT, CREATE or TEMPORARY on the dedicated database | No privileges on the three named schemas. No default EXECUTE on owner-created routines or USAGE on owner-created types. | None |

All seven roles are non-login, non-superuser, non-replication and have neither CREATEDB, CREATEROLE nor BYPASSRLS. The database itself has a separate administrative owner. The five service roles never own objects, assume ownership or migration, inherit peer roles, administer membership, or receive grant options. They have no direct table, column or sequence grants, including TRUNCATE and REFERENCES. Migration identities are trusted DDL identities because the object owner can change its own RLS policies. [PostgreSQL role membership](https://www.postgresql.org/docs/17/sql-grant.html) · [PostgreSQL row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html)

## Effective provisioning privileges after 0007

The privileged `04_provisioning_routine_owner.sql` bootstrap creates `faceaccess_provisioning_owner`, a non-login, non-inheriting role without superuser, CREATEDB, CREATEROLE, replication or BYPASSRLS. The trusted DDL owner has SET-only membership in this role to transfer routine ownership. Service identities have no such membership.

| Principal | Granted privileges |
|---|---|
| `faceaccess_provisioning` | CONNECT, USAGE on `faceaccess_api`, EXECUTE on `faceaccess_api.provision_organization(text,text,text,text,text,text,uuid)`. |
| `faceaccess_provisioning_owner` | USAGE on `faceaccess`, EXECUTE on the two private tenant-context helpers and USAGE on the organization, role and user ID sequences. Owns only the provisioning routine. |
| Runtime, authentication, notification and retention services | CONNECT only. |

The routine owner receives these column-level INSERT grants with a matching INSERT policy on each table. All five policies require the newly allocated transaction tenant, and all 23 restrictive tenant predicates remain in effect.

| Table | Writable columns |
|---|---|
| `organization` | organization_id, name, slug, address, updated_at |
| `role` | organization_id, role_id, name, is_system_role |
| `role_capability` | organization_id, role_id, capability_code |
| `app_user` | organization_id, user_id, role_id, first_name, last_name, username, is_active, updated_at |
| `audit_log` | organization_id, actor_type, action, target_type, target_id, outcome, request_id, metadata |

The owner has no SELECT, UPDATE or DELETE grant, table ownership or schema CREATE privilege. The caller has no direct table, helper or sequence access. The routine allocates a new organization ID from the identity sequence, initializes the private context to that ID, and inserts the tenant and its bootstrap records in one transaction. This requires a fresh transaction and preserves the restrictive tenant policy from the first insert. The new tenant is invisible to concurrent authorization transactions until commit.

Platform operator authentication, production MFA, delegated authority, request correlation and credential enrollment are application responsibilities. The routine records a successful SYSTEM audit event with the database login and request ID. The provisioning service must independently authorize the initiating operator and retain corresponding request evidence. The initial administrator is inactive until the separate authentication enrollment flow verifies and activates the identity.

## Effective initial administrator enrollment privileges after 0008

The privileged `05_initial_admin_enrollment_owners.sql` bootstrap creates `faceaccess_enrollment_approval_owner` and `faceaccess_enrollment_owner`. Each is non-login, non-inheriting and has no superuser, CREATEDB, CREATEROLE, replication or BYPASSRLS. The trusted DDL owner has SET-only membership in each. Service logins cannot assume either owner.

| Caller | Additional privileges |
|---|---|
| `faceaccess_provisioning` | EXECUTE on `faceaccess_api.authorize_initial_admin_enrollment(bigint,bigint,uuid,uuid)`, in addition to its existing provisioning routine. |
| `faceaccess_authentication` | USAGE on `faceaccess_api` and EXECUTE on `faceaccess_api.enroll_initial_admin_password(bigint,bigint,uuid,uuid,text)`. |
| Runtime, notification and retention | CONNECT only. |

Both dedicated routine owners have USAGE on `faceaccess` and EXECUTE on the private tenant context and enrollment preparation helpers. The helper runs with the invoking routine owner's rights. Both owners have only the following column-level SELECT grants and matching permissive policies, subject to the existing restrictive tenant predicate.

| Table | Readable columns | Policy scope |
|---|---|---|
| `organization` | organization_id, is_active, deleted_at, created_at | Active, undeleted organization |
| `role` | organization_id, role_id, name, is_system_role, created_at | Protected Administrator role |
| `app_user` | organization_id, user_id, role_id, is_active, deleted_at, created_at | Context tenant for origin and sole-user checks |
| `audit_log` | organization_id, audit_log_id, actor_user_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata | Successful SYSTEM onboarding evidence only |
| `user_credential` | organization_id, user_id | Enrollment owner only, checks for any existing credential in the tenant |

The approval owner can INSERT only its own approval audit action. The enrollment owner can INSERT a PASSWORD row using `organization_id`, `user_id`, `credential_type` and `secret_hash`, and append its own success audit action. Both audit INSERT grants cover only organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id and metadata. Neither owner has password-verifier SELECT, activation, role mutation, session access, UPDATE, DELETE, table ownership or schema CREATE privileges. The approval owner has no credential privilege. The individual service callers have no direct grants on tables, sequences or private helpers.

Restrictive audit policies reserve the three onboarding actions to their respective routine owners and prohibit their UPDATE and DELETE until a reviewed lifecycle policy is implemented. Unique partial indexes reject reused approval UUIDs and more than one initial password-enrollment success per organization. The approval and enrollment transactions require fresh READ COMMITTED context, serialize using `pg_advisory_xact_lock(organization_id)` (the one-bigint tenant authorization key space), and revalidate current tenant and protected identity. The initial password hash is created atomically with the success audit. No general cross-tenant reads, pre-context exceptions, account activation, factor enrollment or session issuance are available through these routines.

The provisioning service must verify an independently authorized platform operator with production MFA before approving a specific enrollment. The authentication service must separately verify the intended administrator using a secure, short-lived and single-use identity challenge, and bind the verified subject to the internal approval and provisioning request. The approval UUID is an internal correlation identifier for the two trusted services. It does not establish authentication of an end user. The production identity-verification, MFA and activation flows remain pending under O02, O10 and O11. See [setup and routine invocation](README.md#initial-administrator-password-enrollment-0008).

## RLS baseline and future routine allowlist

Migration `0006` enables and forces RLS on all 23 application tables. Each has a restrictive tenant predicate for visibility and writes. At that baseline there are no permissive policies or service schema, table, sequence or routine grants. Follow-on migrations define and test individual business routines, adding only the caller's schema USAGE and named EXECUTE plus the routine owner's narrowly scoped permissions and policies. The entries below specify the maximum allowed operations.

The Step 43 [independent design review](../docs/Step43SecurityReview.md) recommends retaining the exact current RLS boundary for the activation-only increment, keeping platform approval, password and MFA proof authorities isolated, and grouping routine owners only by truly shared privilege sets. Proposed new grants and any operational flow infrastructure remain pending management approval. The effective matrix through 0008 is unchanged.

| Caller | Allowed routine operations and underlying data | Explicit exclusions and controls |
|---|---|---|
| Runtime | Tenant-scoped management of users, facilities, devices, plan terms and permissions. Authorized role mutations via guarded routines. Record or withdraw consent, enroll or erase templates, return eligible encrypted templates to recognition. Record access decisions, commands and hardware outcomes, read authorized history/statistics, manage preferences and append audit records. | No password/MFA verifiers, refresh-token hashes, general cross-tenant lookups, unguarded role assignment, audit updates or hard purge. Protected account recovery uses the authentication path with independent authorization. |
| Authentication | Narrow active organization, session, device and refresh-token locator lookups before tenant context. Verify identity through minimal user/role and credential projections. Manage password/MFA credential lifecycle, session expiry and revocation, refresh rotation/reuse and audited recovery. | No full directory listing, general tenant queries, role/capability assignment, biometric templates, gate dispatch or notification operations. Credential mutation applies current delegation and target checks. |
| Provisioning | Create an organization and seed only its initial roles, capabilities and administrator binding in one authorized, audited onboarding operation. Independently approve initial administrator enrollment and hand off credential creation to authentication. | No credentials or ongoing user/role administration across tenants. No schema DDL or role membership management. Restrict authority to the onboarding operations. |
| Notification | Lookup eligible tenants/jobs or authenticated provider route using narrow scopes. Read required event projections, current opt-in revision, recipient capability and current verified destination. Claim, revalidate, send, retry, cancel and reconcile jobs. Record normalized delivery receipts. | No raw biometrics, arbitrary contact export, opt-in changes, credentials, gate commands or operational source mutations. Verify provider signatures before lookup. |
| Retention | Tenant-scoped expiry, deletion or redaction of the eligible records and dependent references enumerated in the lifecycle policy. Revoke/close where deletion requires it, and append audit evidence. | No general reads of credential secrets, destinations or biometric ciphertext. No unbounded purge, schedule overrides, arbitrary updates, grant management or DDL. Check retention scope and legal holds in the lifecycle path. |

### Routine implementation constraints

- Provision operation-specific non-login routine owners through authorized cluster administration before their follow-on migrations. Keep them separate from service callers and table ownership. Split bootstrap lookup, onboarding, scheduler/webhook, protected administration and tenant-scoped data paths by trust boundary. Grant each routine owner only necessary table operations, columns and sequences with matching narrowly scoped permissive RLS policies. No owner membership or BYPASSRLS for these identities.
- Use qualified object names and a fixed safe search path in security-definer routines. Revoke PUBLIC EXECUTE in the creating transaction for every routine, including ones created by a role other than `faceaccess_owner`. Grant named signatures explicitly. PostgreSQL applies default privileges of the creating role. [PostgreSQL default privileges](https://www.postgresql.org/docs/17/sql-alterdefaultprivileges.html)
- Use the private `faceaccess.set_tenant_context(bigint)` helper on the primary after a verified identity and tenant authorization check. It binds transaction-local context to the current transaction ID and rejects a tenant switch. `faceaccess.current_tenant_id()` returns NULL for missing, invalid, overflowing or stale context. Grant helper execution only to the required trusted routine owner. The transaction stamp protects against connection residue. Custom settings remain mutable by principals with arbitrary SQL access and do not establish identity.
- A permissive policy alone cannot open a pre-context path through the restrictive predicate. Any bootstrap exception requires a separate reviewed migration that narrowly scopes the exception and tests it against the existing tenant boundary. [PostgreSQL row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html)
- All security-sensitive tenant writers and final authorization routines must share the one-bigint transaction advisory lock on the organization ID introduced in 0008 before any user, credential, consent or command row locks. Use READ COMMITTED and fresh reads after acquiring it. The migration runner and extension provisioning use a separate two-integer key space. Enrollment does not mutate the user row, so it needs no UPDATE grant or row lock. The tenant lock protects revalidation and the unique indexes guard the credential and completion records. [PostgreSQL advisory locks](https://www.postgresql.org/docs/17/explicit-locking.html#ADVISORY-LOCKS)
- Keep caller identities separate in connection pools. Provision environment-specific principals outside this repository with only their assigned role. Service memberships inherit CONNECT and named routine privileges, with SET and ADMIN disabled. Deployers receive the migration role with INHERIT for CONNECT and explicit SET so the authorized deployment identity can assume the owner through the SET chain. Use short-lived deployment access and separate database connection controls for other databases on shared clusters.
