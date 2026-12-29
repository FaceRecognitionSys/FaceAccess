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

Management approved the Step 43 activation-first architecture following the [independent design review](../docs/Step43SecurityReview.md). It retains the exact existing RLS policies, uses one private PostgreSQL flow relation, and isolates platform approval, password and MFA proof authorities. The 0009 grants below implement the [specification](../docs/Step43ActivationSpecification.md) for development and isolated testing. The effective matrix through 0008 is unchanged.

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

<a id="0009-activation-privilege-specification-pending-implementation-approval"></a>

## 0009 activation privileges

**Architectural direction approved under D15.** The [Step 43](../docs/Step43ActivationSpecification.md) grants and boundaries apply in development and disposable testing. Keep all existing service role grants, RLS policies and prior migration bodies intact in the repository. The one narrowly reviewed elevation in a new migration is column SELECT (credential_id) for the existing `faceaccess_enrollment_owner`, allowing RETURNING the ID of its own newly inserted 0008 password row under its existing tenant-scoped SELECT policy. The replacement 0008 API signature, caller, owner, all other grants and one-time checks remain unchanged.

### New callers, ownership and connection boundaries

Bootstrap 06 adds the roles below and an empty private schema. Service group roles and definer roles are NOLOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS. Environment-specific service logins receive exactly one assigned service group membership with INHERIT TRUE, SET FALSE, ADMIN FALSE; no peer membership. The three distinct workloads use independently protected connections and service credentials. Withhold shared-environment login membership until actual verifier/proof implementation, acceptance tests and deployment approval. Group roles receive CONNECT and USAGE on faceaccess_api, only the explicit named signatures listed in [section 5 of the specification](../docs/Step43ActivationSpecification.md#5-migration-0009-routine-interface-contract). No table, column, sequence, internal schema/helper or ownership grant to service callers.

| Service caller | Permitted named routines in faceaccess_api | Non-login owner |
|---|---|---|
| `faceaccess_activation_approval` | issue_initial_admin_activation, redeem_initial_admin_activation, close_initial_admin_activation, get_initial_admin_activation_status, hold_initial_admin_activation, get_initial_admin_activation_hold_status | `faceaccess_activation_approval_owner` |
| `faceaccess_admin_password_verifier` | claim_initial_admin_password | `faceaccess_activation_password_lookup_owner` |
| Same password caller | record_initial_admin_password_verified, record_initial_admin_password_failure | `faceaccess_activation_password_result_owner` |
| `faceaccess_admin_mfa_verifier` | claim_initial_admin_totp_setup, store_initial_admin_totp, claim_initial_admin_totp_verification, record_initial_admin_totp_failure, revoke_closed_pending_totp | `faceaccess_activation_totp_owner` |
| Same MFA caller | confirm_totp_and_activate_initial_admin | `faceaccess_activation_finalize_owner` |
| No service caller (private, EXECUTE limited to the platform approval owner) | faceaccess_auth_internal.resolve_initial_activation_subject, assert_original_inactive_subject | `faceaccess_activation_eligibility_owner` |
| No service caller (private, EXECUTE limited to the five outer owners named above) | faceaccess_auth_internal.assert_initial_activation_subject | `faceaccess_activation_eligibility_owner` |
| No service caller (private, EXECUTE limited to approval, password lookup/result and TOTP owners) | faceaccess_auth_internal.activation_budget | `faceaccess_activation_eligibility_owner` |
| No service caller (private, EXECUTE only for activation approval owner) | faceaccess_auth_internal.read_initial_admin_hold | `faceaccess_activation_eligibility_owner` |

The trusted DDL owner receives SET-only membership with INHERIT/ADMIN FALSE in the dedicated routine owners. The private schema faceaccess_auth_internal and its sole infrastructure table are owned by faceaccess_owner, with PUBLIC and service privileges revoked. Each of the five outer owners and eligibility owner has USAGE on faceaccess and faceaccess_auth_internal. The five outer owners also have USAGE on faceaccess_api for the common typed results, plus privileges listed below. Outer owners get EXECUTE on private current_tenant_id/set_tenant_context and the three eligibility helpers. Eligibility owner gets EXECUTE only on current_tenant_id. No durable CREATE rights; grant temporary schema CREATE only to transfer function ownership, revoke in migration transaction. Fix search_path to pg_catalog, pg_temp, qualify all names, set row_security on, revoke PUBLIC EXECUTE on every new routine and private guard function. No direct service SET ROLE, schema DDL, session/refresh/device/gate/recovery routine grant.

### Eligibility owner application metadata SELECT

This private SECURITY DEFINER avoids exposing password/TOTP verifier columns to routines that inspect other credential types and original provenance. It only runs in the already initialized context under the tenant lock and returns the resolved/validated IDs, input-profile and binding status specified in the contract. There are no INSERT, UPDATE, DELETE or secret-column grants.

| Table | SELECT columns | Permissive SELECT scope, always AND the existing tenant boundary |
|---|---|---|
| organization | organization_id, is_active, deleted_at, created_at | Context tenant. The helper requires active and undeleted for issue, proof and hold. |
| role | organization_id, role_id, name, is_system_role, created_at | Context tenant. The helper requires the original protected Administrator role. |
| role_capability | organization_id, role_id, capability_code | Context tenant; exact protected role query in helper |
| app_user | organization_id, user_id, role_id, is_active, deleted_at, created_at | Context tenant for sole-user/original-state checks |
| user_credential | organization_id, credential_id, user_id, credential_type, expires_at, revoked_at, mfa_enrolled_at, mfa_last_counter | Context tenant for current/historical credential state and same-subject checks. Verifier and key columns are inaccessible. |
| auth_session | organization_id, user_id | Context tenant, EXISTS only to reject prior session history for exact original user |
| audit_log | organization_id, audit_log_id, actor_user_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id, metadata | Context tenant, limited to organization_provisioned, initial_admin_enrollment_authorized, initial_admin_password_enrolled, initial_admin_activation_issued, initial_admin_activation_held, initial_admin_activated. Original provenance checks require SYSTEM SUCCESS. |

The eligibility owner has non-secret column SELECT on the private flow relation for authoritative past-flow budget checks. State-based RLS on the outer owners otherwise excludes some historical attempts. Outer owners bind exact currently authorized flow to eligibility checks. Hold uses original inactive identity proof without requiring an unambiguous legacy password ID; hold never grants eligibility. Status/cancel/expiry/cleanup on an exact known flow may run when the original subject/organization is inactive or past expiry, allowing denial and cleanup only.

### Flow-relation grants

All five outer owners have SELECT on the following non-digest fields of faceaccess_auth_internal.initial_admin_activation_flow: organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id, password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref, identity_evidence_ref, proofing_operator_ref, approving_operator_ref, state, version, factor_credential_id, created_at, expires_at, identity_verified_at, password_verified_at, password_valid_until, challenge_attempts, password_attempts, totp_attempts, claim_id, claim_kind, claim_expires_at, closed_at, close_reason. These fields support exact-flow proof checks, conservative per-subject accounting and reconciliation. Their permissive SELECT policy is scoped by the new identical restrictive tenant_boundary on the infrastructure table, with no cross-tenant exception. Exact ID/state/digest binding occurs in fixed routine predicates. No owner can return an arbitrary flow projection.

| Owner | Additional SELECT | INSERT columns | UPDATE columns |
|---|---|---|---|
| activation_approval_owner | challenge_digest only | organization_id, flow_id, user_id, role_id, provisioning_audit_id, password_enrollment_audit_id, password_credential_id, binding_mode, password_input_profile, legacy_provenance_ref, identity_evidence_ref, proofing_operator_ref, approving_operator_ref, challenge_digest, created_at, expires_at (remaining initial fields use defaults/nulls) | state, version, challenge_digest, handle_digest, identity_verified_at, challenge_attempts, claim_id, claim_kind, claim_expires_at, closed_at, close_reason |
| activation_password_lookup_owner | handle_digest only | None | version, password_attempts, claim_id, claim_kind, claim_expires_at |
| activation_password_result_owner | handle_digest only | None | state, version, handle_digest, password_verified_at, password_valid_until, claim_id, claim_kind, claim_expires_at, closed_at, close_reason |
| activation_totp_owner | handle_digest only | None | state, version, totp_attempts, claim_id, claim_kind, claim_expires_at, factor_credential_id, handle_digest, closed_at, close_reason |
| activation_finalize_owner | handle_digest only | None | state, version, handle_digest, claim_id, claim_kind, claim_expires_at, closed_at, close_reason |

Owner abbreviations in this table have the faceaccess_ prefix in the caller/owner table. No DELETE, TRUNCATE, REFERENCES, TRIGGER or MAINTAIN grants. For INSERT platform-only permissive WITH CHECK exact CHALLENGE_PENDING initial shape and context. For UPDATE, add the following owner-specific USING (old state) and WITH CHECK (new state), with exact identity, version, deadline, proof, claim and column transitions enforced by the locked routines and old/new trigger in the [schema contract](../docs/Step43ActivationSpecification.md#2-private-activation-flow-relation).

| Flow owner | USING | WITH CHECK |
|---|---|---|
| Approval | Any nonterminal state | CHALLENGE_PENDING, PASSWORD_PENDING, CANCELLED or EXPIRED; routine/trigger allow only exact redemption or terminalization |
| Password lookup (claim) | PASSWORD_PENDING | PASSWORD_PENDING |
| Password result | PASSWORD_PENDING | PASSWORD_PENDING, PASSWORD_VERIFIED or CANCELLED |
| TOTP | PASSWORD_VERIFIED or TOTP_PENDING | PASSWORD_VERIFIED, TOTP_PENDING or CANCELLED |
| Finalizer | TOTP_PENDING | ACTIVATED |

Terminal flow UPDATE denied by policies and transition guard. UPDATE scope is always narrowed further by existing-style restrictive context policy and routine exact predicates; policy alone cannot compare OLD and NEW. No cross-tenant or pre-context policy.

### Outer owner application-table privileges

The approval owner has no application-table reads or non-audit application-table writes. It uses the private eligibility helper for metadata. Credential rows accessed by other outer owners use a permissive SELECT policy by role and credential_type, always constrained by the existing tenant predicate. The routines check exact bound subject, credential ID, role, active flow, deadlines and claim. The eligibility helper supplies checks on other credential types without exposing their verifiers. All roles not listed retain existing privileges.

| Owner | Table | Exact grants |
|---|---|---|
| Password lookup | user_credential (PASSWORD only) | SELECT organization_id, user_id, credential_id, secret_hash, locked_until |
| Password result | user_credential (PASSWORD only) | SELECT organization_id, user_id, credential_id, failed_attempts, locked_until. UPDATE failed_attempts, locked_until, last_used_at |
| TOTP | user_credential (pending TOTP only) | SELECT organization_id, user_id, credential_id, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, mfa_last_counter, mfa_enrolled_at, failed_attempts, locked_until, revoked_at. INSERT organization_id, user_id, credential_type, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, created_at, expires_at. UPDATE failed_attempts, locked_until, revoked_at |
| Finalizer | user_credential (unrevoked TOTP only) | SELECT organization_id, user_id, credential_id, mfa_factor_id, mfa_secret_encrypted, mfa_key_ref, mfa_last_counter, mfa_enrolled_at, locked_until, revoked_at. UPDATE mfa_last_counter, mfa_enrolled_at, expires_at, last_used_at, failed_attempts, locked_until |
| Finalizer | app_user | SELECT organization_id, user_id, role_id, is_active, deleted_at. UPDATE is_active, updated_at |

PostgreSQL also evaluates SELECT RLS on the factor's enrolled result row during the finalizer's UPDATE. The finalizer SELECT policy therefore covers unrevoked TOTP rows. Its routine selects and locks only the exact unverified factor and its UPDATE policy requires the pending shape on the original row and the enrolled shape on the result row.

Password-result UPDATE policy USING PASSWORD unrevoked, WITH CHECK PASSWORD unrevoked; routine rechecks time and lock state. TOTP INSERT policy requires TOTP, unrevoked unverified pending shape, required UUID/expiry and no hash. TOTP-owner UPDATE policy USING TOTP unrevoked pending (enrollment and counter NULL), WITH CHECK TOTP pending (allows revoked_at transition), with exact bound pending flow or terminal cleanup. Finalizer TOTP UPDATE USING unrevoked pending, WITH CHECK unrevoked enrolled and accepted counter non-null, expiry NULL. Finalizer app_user SELECT undeleted; UPDATE USING inactive undeleted, WITH CHECK active undeleted; exact original user/role and affected row counts under tenant/user/flow/credential locks in routine. Use INVOKER old/new guards for credential and flow immutability/monotonic state, not broader read/update permissions. No password hash mutation, verified-factor revoke/seed rotation, role/contact mutation or session/refresh write rights. Identity INSERT/RETURNING obtains only returned credential_id with column SELECT and matching policies; no additional explicit sequence privilege is needed for GENERATED ALWAYS AS IDENTITY defaults (verify in tests).

### Reserved activation audit writes

All five outer owners may INSERT only organization_id, actor_type, action, target_type, target_id, outcome, occurred_at, request_id and metadata on audit_log. Null actor_user_id and ip_address use defaults. No direct UPDATE, DELETE or general SELECT. Eligibility owner has the read scope above. Add matching permissive and additive restrictive policies for these exact action sets, with required actor/target/outcome/correlation shape and typed metadata in [specification section 6](../docs/Step43ActivationSpecification.md#6-audit-and-reserved-action-contracts).

| Action | Allowed INSERT owner(s) |
|---|---|
| initial_admin_activation_issued, initial_admin_activation_identity_verified, initial_admin_activation_held | Approval only |
| initial_admin_activation_claimed | Password lookup (PASSWORD claim) or TOTP (TOTP_SETUP/TOTP_VERIFY claim) |
| initial_admin_activation_password_verified | Password result only |
| initial_admin_activation_totp_started, initial_admin_activation_factor_revoked | TOTP only |
| initial_admin_activation_failed | Approval for CHALLENGE/platform denial, password lookup/result for PASSWORD, TOTP for TOTP_SETUP/TOTP_VERIFY, finalizer for FINALIZE; routine validates phase, reason and exact bound subject |
| initial_admin_activation_closed | Approval, password result or TOTP owner, each for its authorized terminal operation |
| initial_admin_activated | Finalizer only |

Existing 0008 reserved evidence policies remain as-is. New policies protect the new actions from generic audit INSERT and from UPDATE/DELETE by all non-superuser roles (including later retention until reviewed evidence lifecycle). Migration 0009 retains all prior policies and adds only the documented column-level grants and scoped policies. Static scope does not prove actual end-user crypto results: deploy role memberships only after the [acceptance tests](../tests/database/README.md#migration-0009-activation-acceptance) and separate trusted service isolation checks pass.

## 0010 administrator login privileges

Bootstrap 07 creates separate NOLOGIN roles and routine owners for login password, MFA finalization and session handling. The migration grants only named APIs to the matching services. Callers retain no direct table or tenant-context helper privileges. Login owners have column-limited projections and tenant policies under existing forced RLS.

| Service | Allowed operations |
|---|---|
| Login password | Exact tenant/username lookup of the activated administrator and original PHC/profile. Record scoped password failures or append the short-lived password proof receipt after verification. |
| Login MFA | Claim a matching protected password-proof attempt, read only the bound verified factor envelope and key reference, update its attempts/counter, and create one MFA session plus refresh digest atomically. No PHC read. |
| Login session | Check the exact signed subject/session and current authorization, rotate refresh digests, revoke on logout or replay, and support trigger-driven lifecycle revocation. No verifier reads. |

The MFA worker accepts the request-bound password handoff only on its private verifier channel. Protected audit records bind each attempt UUID, tenant, subject, snapshot digest and deadline. RLS prevents unrelated audit writers from creating or rewriting these records. The password receipt, MFA claim and terminal outcome have distinct authority and uniqueness. The credential guard still reserves initial factor enrollment to 0009 and limits the 0010 MFA finalizer to advancing an already confirmed factor. Future lifecycle writers must take the tenant authorization lock before mutating account, role, capability or credential state. Production memberships remain withheld.

Migration 0011 preserves these grants, owners and policies. The private eligibility helper rechecks credentials with a current snapshot and clock after acquiring the tenant authorization lock, including when a credential expires during the wait.

## 0012 tenant role administration privileges

Bootstrap 08 adds NOLOGIN `faceaccess_role_admin` and `faceaccess_role_admin_owner`. The isolated administration worker authenticates with a distinct fixture login, its own pool and private gateway channel. Only the service has EXECUTE on `admin_role_list(bigint,bigint,bigint,bigint,bigint)`, `admin_role_user(bigint,bigint,bigint,bigint,bigint)` and `admin_role_change(bigint,bigint,bigint,bigint,uuid,text,bigint,jsonb,jsonb)`. The service receives no table, sequence, context-helper or verifier access. Other service grants remain unchanged.

| Non-login owner | Scoped purpose |
|---|---|
| `faceaccess_role_admin_owner` | SELECT role/capability and minimal user-role/account status fields, INSERT/UPDATE/DELETE only relevant custom role fields and capability rows, UPDATE only user role_id/updated_at for active non-administrator users. Existing tenant RLS applies. System-role definitions are protected by operation-specific policies. Private helper privileges cover tenant initialization, eligibility validation and legacy PASSWORD session/refresh revocation using non-secret IDs and timestamps. |
| `faceaccess_login_session_owner` | Owns private `role_admin_live`; uses its existing Step 44 session and activation-bound eligibility projection, returning only capabilities and MFA verification time to the new routine owner. The new owner receives no `user_credential` or activation-evidence SELECT grant. |
| `faceaccess_role_admin_owner` audit scope | INSERT exact `admin_role_created`, `admin_role_updated`, `admin_role_deleted`, `admin_role_assigned` and `admin_role_read_denied` receipts for verified USER actors. SELECT mutation-action correlation and outcome fields for replay detection. A partial unique index prevents duplicate success by tenant/request. RLS protects reserved actions from other writers, updates and deletion. Denied target IDs are omitted to avoid disclosing unknown or foreign objects. |

The gateway validates signed tenant/user/session/expiry claims and sends them privately to the worker; PostgreSQL rechecks live eligibility, MFA freshness, delegation, expected state and protected accounts in the authorization transaction. The database treats the authenticated worker as the trusted gateway delegate, so deployment-level worker and channel isolation remains a production gate. Existing 0010 triggers revoke PASSWORD_TOTP sessions and families, and 0012 revokes affected legacy PASSWORD families in the same mutation transaction. No production membership is enabled. See the [Step 45 design](../docs/DECISIONS.md#step-45-implementation-design).

The [45.2 consolidated acceptance](../tests/database/README.md#step-452-consolidated-tenant-role-administration-acceptance) verified exact API/PUBLIC privileges, non-login owner attributes and secret-column isolation, actual restricted connections and tenant-context reuse, cross-tenant owner-level RLS in rollback-only fixtures, and reserved audit receipt protection independently of ordinary service grants. The isolated result is submitted for management approval. Deployable service authentication, credentials and workload isolation remain production decisions.

## 0013 tenant user management privileges

Bootstrap 09 adds non-login `faceaccess_user_admin` and `faceaccess_user_admin_owner` with no ownership of application tables or RLS bypass. Only the service receives the seven named EXECUTE grants listed with the [database contracts](README.md#isolated-tenant-user-management-0013). It has no private schema, context setter, sequence, table, credential verifier or embedding access. The role administration service keeps its separate grant for assignment.

| Owner | Scoped authority |
|---|---|
| `faceaccess_user_admin_owner` | Read tenant role/capability predicates, user profile and encrypted contact fields. Insert subordinate user rows and update only profile, state and contact columns; no changes to role, identity or creation timestamp, and no hard user deletion. Contact routine can only clear verification. The owner can inspect minimal selected fields needed for protected provenance, entitlement, credential and consent invalidation, scoped legacy session-family revocation and pending command/job cancellation. The template cleanup grant permits deletion for a soft-deleted user and excludes embedding ciphertext SELECT. |
| `faceaccess_login_session_owner` | Retains existing Step 44 eligibility and MFA-session authority. A private tenant-bound wrapper revokes the affected user's MFA families using the existing revocation helper. The user owner can execute the private wrapper and read the existing live session result without receiving PHC or MFA projection grants. |
| `faceaccess_user_admin_owner` audit scope | Append allowlisted `admin_user_*` USER actions with exact typed metadata, scoped actor/target and UUID correlation. Read only the relevant reserved provenance and user-management receipts. Restrictive audit guards deny other writers and rewrites/deletion. A tenant/request unique success index prevents duplicate success. |

Private triggers under the user owner cancel only affected PENDING manual OPEN commands as part of existing role assignment and role-definition/capability updates. Full lifecycle cancellation follows exact tenant and subject proofs. All new policies are additive to the existing restrictive tenant boundary. General worker access, real key custody, production memberships and deployment assurance remain pending.

## 0014 tenant facilities management privileges

Bootstrap 10 adds non-login `faceaccess_facility_admin` and `faceaccess_facility_admin_owner`. The dedicated service can execute only `admin_facility_read` and `admin_facility_change`. It has no direct application-table, private-helper, credential or tenant-context authority. The routines run as the non-login owner with forced RLS and the shared live-session helper.

The owner can read the tenant activity and facility hierarchy, insert allowed facility columns and update descriptive fields, location time zone, local activity and revision. It cannot write parent or point type after creation, set hardware status or delete records. Its schedule projection checks daily windows and expiry without reading recipient identities. Its command grant can cancel unacknowledged pending central entry OPEN rows. Audit writes use reserved typed `admin_facility_*` receipts with a unique success correlation per tenant and restrictive rewrite/deletion guards. [Routine contracts](README.md#isolated-tenant-facilities-management-0014)

## 0015 tenant access-plan and subscription privileges

Bootstrap 11 adds non-login `faceaccess_subscription_admin` and `faceaccess_subscription_admin_owner`. The worker role has just three routine execution grants and no direct application-table or context-setter access. The owner works under forced RLS. The plan routines require `manage_access_plans`, and term routines require `manage_subscriptions`. Both check the current administrator session and appropriate MFA window.

The owner has scoped read and write columns on plans and terms, with no delete or identity/parent updates. It can lock an eligible user with a minimal identity projection. The column UPDATE grant required by PostgreSQL for this lock is paired with an RLS policy that rejects user writes. It has no authentication secret, permission schedule or command authority. The reserved `admin_entitlement_*` audit actions have typed metadata, one success per tenant/request and restrictive rewrite and deletion policies. [Routine contracts](README.md#isolated-tenant-access-plans-and-subscriptions-0015)

## 0016 tenant permission management privileges

Bootstrap 12 adds non-login `faceaccess_permission_admin` and `faceaccess_permission_admin_owner`. The worker has only the two permission API routine grants. It has no table reads, context-setter, private evaluator, credential access, or general command authority. The non-login owner works under forced RLS and uses the existing live `manage_access_permissions` and MFA checks.

The owner can write permission validity, status and revisions. Subject, zone and actor bindings stay immutable through the API. It can read minimal dependency columns and lock user, plan and facility rows using column UPDATE grants paired with policies that reject dependency writes. Queue writes are restricted to cancellation of unacknowledged pending automatic OPEN commands selected by the routine's tenant, zone and subject match. The owner can append protected, typed `admin_permission_*` receipts. Success correlation is unique per tenant/request. [Routine contracts](README.md#isolated-tenant-permission-management-0016)

## 0017 isolated device administration and identity

Bootstrap 13 creates two non-login groups and dedicated non-login routine owners without table ownership or RLS bypass. Admin worker access is limited to `admin_device_read` and `admin_device_change`. Device identity worker access is limited to `enroll_device` and `verify_device` from the trusted mutual TLS listener. Neither service group receives direct table or context-helper access.

The administrator owner registers devices, writes metadata and retirement columns, issues or cancels private grants and cancels matching pending OPEN rows under the tenant lock. Only the identity owner installs the fingerprint, consumes a bound grant and appends the protected enrollment receipt. Both owners have limited hierarchy and session helper access under forced tenant RLS. Only the identity owner can read the enrollment digest for matching. No device role receives credential verifiers or generic audit writes. [Design and acceptance criteria](../docs/DECISIONS.md#step-51-implementation-design)

## 0018 isolated biometric privileges

Bootstrap 14 uses non-login evidence, consent and biometric administration groups and separate non-login definer owners. Callers receive the named routine grants only. The evidence service can execute `record_biometric_evidence` and cannot mutate consent or templates. The consent worker can execute `apply_biometric_consent`, including scoped template deletion and pending face OPEN cancellation. The administrator worker can execute `admin_biometric_list` and `admin_biometric_template`, and does not receive subject evidence issuance or consent mutation authority.

Definer owners run under forced tenant RLS and use column-level privileges for the state they read or change. Ciphertext is insert-only for the biometric administrator owner. Services have no direct table access, context setter, role escalation or general audit access. The subject and administrator paths share the account-lifecycle tenant/subject lock order. Reserved receipts protect evidence ownership, one-time use and successful mutations. [Step 52 design](../docs/DECISIONS.md#step-52-implementation-design)

## 0019 isolated terminal password privileges

The evidence group can execute `record_terminal_password_evidence` only. The lifecycle group can execute `apply_terminal_password` and has no hash read access. The verifier can execute `begin_terminal_password` and `finish_terminal_password` with access to scoped Step 53 password verifiers and attempt counters. The private consumer can execute `consume_terminal_password` with current receipt and state checks, without access to hashes. Dedicated non-login owners are constrained by forced tenant RLS and explicit column grants. The roles cannot issue sessions, authorize physical entry, mutate roles or dispatch gate commands. [Step 53 contract](../docs/DECISIONS.md#step-53-implementation-design)

## 0020 isolated access decision privileges

The `faceaccess_access_decision` service can execute `authorize_terminal_access` only. Its non-login owner gets minimum tenant-scoped eligibility columns and append-only decision and audit privileges. The private claim runs as the existing terminal proof owner and its signature is callable by the decision owner only. The existing Step 53 API wrapper retains its grants and response shape. The decision caller cannot access password verifiers, modify grants or create gate commands. [Decision contract](../docs/DECISIONS.md#step-54-implementation-design)

## 0021 isolated administrator history privileges

`faceaccess_history_reader` executes only `admin_access_history` and `admin_audit_history`. The non-login owner can read only the projected columns and columns needed for tenant filtering and anonymization. It can append only protected success receipts for the two history routes. It has no access to raw audit metadata, IPs, credential material or gate history. Existing forced RLS applies throughout. The database checks the live session, five-minute MFA freshness and the route's capability for each page. [Design](../docs/DECISIONS.md#step-55-implementation-design)

## 0022 isolated administrator access statistics privileges

`faceaccess_history_reader` receives execution of `admin_access_statistics` in addition to the Step 55 reads. The non-login statistics owner can select only tenant, timestamp, access point, authentication method and outcome columns from `access_log` under forced RLS. Its audit privilege is limited to appending protected statistics read receipts. It cannot read identity columns, audit metadata or hardware history. Every report requires a live administrator session, five-minute MFA freshness and `view_access_logs`. [Step 56 design](../docs/DECISIONS.md#step-56-implementation-design)

## 0023 isolated subject facial enrollment privileges

`faceaccess_face_enrollment_evidence` executes only `record_facial_enrollment_evidence`. Its non-login owner reads current tenant, subject and consent eligibility and appends the reserved enrollment evidence. `faceaccess_face_enrollment` executes only `preflight_facial_enrollment` and `persist_facial_enrollment`. Its non-login owner reads the protected evidence and required metadata, locks the subject, inserts bound ciphertext, and appends the reserved success receipt. It cannot read stored ciphertext, access credentials, change consent, or write gate commands. Existing forced RLS and the shared tenant lock apply. [Step 58 design](../docs/DECISIONS.md#step-58-implementation-design)

## 0024 isolated Step 59.1 recognition privileges

| Principal | Intended authority |
|---|---|
| `faceaccess_recognition_reader` | Execute only `snapshot_facial_recognition` and `revalidate_facial_recognition` with the verified camera binding. |
| `faceaccess_recognition_owner` | Reuse the Step 51 device verifier for live camera and facility eligibility and tenant context. Read the required tenant, user, consent, protected consent receipt and encrypted template columns under forced RLS. The owner is non-login and has no RLS bypass. |
| Recognition custody and matcher | Accept bounded jobs over the dedicated private channel. Use only tenant-scoped recognition decryption keys and return internal outcomes. Operate without a database login. |

Direct table access, owner assumption, raw context setters, credential access and application writes are outside the reader's grants. Existing enrollment, administrator and device services keep their separate grants. [Step 59 design](../docs/DECISIONS.md#step-59-implementation-design)

## 0025 isolated biometric access privileges

| Principal | Authority |
|---|---|
| `faceaccess_biometric_authorization` | Executes only `authorize_facial_access` with the private worker's attempt binding. |
| `faceaccess_biometric_authorization_owner` | Non-login owner under forced RLS. Executes the restricted face snapshot and permission helpers. Reads only the required permission and facility projection and appends a `FACE/PASSED` decision and protected receipt. |
| `faceaccess_recognition_owner` | Holds the existing encrypted candidate projection. The narrow authorization helper returns the snapshot digest, supporting winner metadata and earliest expiry. |

At migration 0025, the biometric login has no direct table, schema creation, owner assumption, ciphertext, password proof, enrollment, session or gate privileges. The new receipt is reserved to its non-login owner and protected against mutation. Password authorization retains its existing grants. [Step 61 design](../docs/DECISIONS.md#step-61-proposed-design)

## 0026 isolated gate command privileges

The existing password and biometric execution roles can invoke their own decision-only and simulated-command routines. Their non-login owners can invoke the shared queue helper in the verified tenant transaction. The queue helper is unavailable to service logins and accepts only a granted row from that transaction through the vetted decision routines. The two roles retain independent proof paths.

`faceaccess_gate_simulator` can execute only `acknowledge_simulated_open`. `faceaccess_gate_command_owner` is non-login and subject to forced RLS. It reads the projected device, grant and proof metadata, writes isolated automatic command rows, and can transition those rows only from `PENDING`. Its audit grants cover command queueing, withholding and simulator outcomes. It has no access to password hashes, biometric ciphertext or enrollment digests. Credential and subscription triggers run under their existing lifecycle transaction and tenant lock. [Step 62 design](../docs/DECISIONS.md#step-62-proposed-design)

## 0027 isolated manual gate privileges

`faceaccess_manual_gate` can execute only `admin_manual_gate_command`. `faceaccess_manual_gate_simulator` can execute only `acknowledge_simulated_manual`. Both roles have execute-only access and cannot assume the non-login owner. `faceaccess_manual_gate_owner` uses tenant-restricted session deadline, command and audit projections. It can insert manual commands, perform approved pending transitions, and append protected queue and simulator receipts. It obtains live operator capabilities and controller selection through bounded private helpers. The existing logout, role, account and credential workflows revoke sessions, and the manual cancellation trigger uses that same transaction and tenant context. Automatic command privileges remain independent. [Step 63 design](../docs/DECISIONS.md#step-63-proposed-design)

## 0028 isolated gate outcome privileges

`faceaccess_gate_outcome` can execute the private start, finish and observation routines. It has no table access, acknowledgement authority or owner membership. The non-login owner sees only current-tenant acknowledged or finalized commands, simulator receipts and simulated event projections under forced RLS. It can insert simulated events, append protected start and outcome receipts and finalize acknowledged commands. It has no access-decision, physical telemetry or notification writes. [Step 64 contract](../docs/DECISIONS.md#step-64-proposed-design)

The Step 85 disposable integration uses one short-lived adapter login with inherited execute rights from the existing automatic acknowledgement, manual acknowledgement and outcome roles. Its memberships do not permit `SET ROLE`, and it has no direct table access or owner privileges. Each request uses the enrolled certificate identity from the loopback TLS listener. The native controller receives a client certificate and never receives the adapter login. The ordinary deployment bootstrap does not create this disposable login. [Software controller profile](../firmware/README.md#step-85-software-controller-profile)

## 0029 isolated gate history privileges

`faceaccess_gate_history` can execute only the two administrator gate history routines. Its non-login owner uses forced tenant RLS and column-level history projections. It may append only protected gate history read receipts. Those receipts hold an opaque paging reference and query fingerprint, with no credentials or raw event metadata in the responses. The role cannot mutate gate commands or events. [Step 65 contract](../docs/DECISIONS.md#step-65-proposed-design)

## 0030 notification preferences and history

`faceaccess_notify_preferences` executes subject preference reads and revisions, `faceaccess_notify_verify` executes destination snapshot and digest-bound verification, and `faceaccess_notify_history` executes protected administrator history. The non-login owners have scoped column grants and forced tenant RLS. Only the verifier receives the dedicated decrypt-only contact custody channel. Administrator history has no destination, payload or provider credential projection.

## 0031 isolated notification delivery

`faceaccess_notify_delivery` executes source polling, claiming, eligibility revalidation and provider outcome recording. Its owner has forced RLS, scoped source projections and a single encrypted-destination handoff. `faceaccess_notify_receipts` executes the exact route and occurrence reconciliation routine, with no destination grant. Only the separate isolated transport worker has decrypt-only custody. Authenticated callbacks bind signatures and configured routes before worker dispatch.

## 0032 reminder routine overloads

The only runtime role granted the configurable generation and preparation routines is faceaccess_notify_delivery. Their dedicated non-login owner uses the existing forced-RLS read and queue privileges. Receipt, history, subject, device and administrator roles receive no new access. The private clock predicate is restricted to its delivery owner.

## 0033 operator boundary

The existing login_password service executes operator_password and operator_password_result, login_mfa executes operator_factor and operator_finish, login_session executes operator_logout and history_reader executes operator_history. The corresponding non-login owners use column grants and existing forced tenant RLS. Only the history owner may call the private operator_live check. Session-owner triggers invalidate operator sessions and retire only attested credentials on reassignment. They require the envelope CHECK validator. The op120_ audit namespace is reserved by writer and immutable to services. No runtime role can create the disposable setup receipt.

### 0034 profile

Only facility_admin executes organization_profile via its existing non-login owner. Active tenant RLS and the admin guard apply. New column updates are limited to name, address and revision. No platform authority.

### Step 121 disposable authorities

0035 grants fa121_reader only lifecycle.pin on the private schema. New roles are NOLOGIN, NOINHERIT, NOBYPASSRLS and worker identities cannot switch to their routine owners. Legacy backfill is withheld from application services. No production lifecycle role is bootstrapped.

Only [the disposable cutover](bootstrap/isolated_121_cutover.sql) grants change and status to fa121_transition, admit, challenge and outcome to fa121_gateway, and exited to fa121_supervisor. Each has a separate non-login owner. The existing delivery login loses both prepare overloads and finish, and verification loses direct destination retrieval. Existing authenticated receipts retain reconciliation only. The common application entry requires a transaction pin and live generation. Independent readers and role-specific workers cannot mutate lifecycle state directly. Do not grant the cutover roles on application databases.

### 0035 isolated credential generations

The disposable cutover administrator registers a login OID for an exact organization and revision in forced-RLS `lifecycle.worker_generation`. Runtime roles cannot write that map. The reader owner checks the original login under the tenant lock. Guessing the latest revision fails. A fresh login may revalidate an enrolled device with a consumed receipt. It cannot redeem an earlier open enrollment or an earlier terminal proof. Queue logins lose both prepare signatures, finish and destination custody. Only the gateway can admit a job or challenge and record its outcome. Independent exit observation cannot initiate delivery.

The transition owner also reads the minimum gate identifier and correlated simulation-start evidence to defer revocation while a started OPEN awaits its terminal receipt. The added audit read policy selects only the current tenant's start records. It confers no gate dispatch or outcome authority. Pending and acknowledged STOP and CLOSE retain priority.

The [0035 contract inventory](../tests/database/lifecycle_contracts.txt) freezes 106 schema-qualified signatures with result, owner and explicit non-owner execute grantees. A dash means no such grant. Review any change against the migration and role matrix. Never regenerate expectations as part of a test. The three- and four-argument generators are allowed to the claimant. Both prepare overloads and finish are denied. Only the configured-lead prepare overload is granted to the gateway owner.

**Package B restore boundary.** Step 156 excludes all worker principal OIDs from the isolated 0035 archive. Role names and grants are recreated with NOLOGIN in a separate disposable cluster. Only the disposable recovery administrator performs comparisons. A source OID is never a credential or a reason to grant access after restore. The ordinary 0034 restricted probes retain their separate temporary credentials.
