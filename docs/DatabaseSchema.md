# FaceAccess — Database Schema

**Version:** 1.0 design baseline, 2026-12-21

**Status:** Conditionally approved architecture. All 23 tables, forced RLS, organization provisioning and initial administrator password enrollment have passed disposable PostgreSQL tests through migration 0008. D15 approves the activation-first direction with one private infrastructure relation. The [0009 schema delta](#43-initial-administrator-activation-0009) and [implementation specification](Step43ActivationSpecification.md) are conditionally approved for development and isolated tests. The 23 application entities remain the baseline. See [requirements](Requirements.md), [decisions](DECISIONS.md), [technology stack](TechStack.md) and the separate [activation sequence](Step43ActivationSequence.drawio).

## 1. Conventions and enforcement

- All columns are `NOT NULL` unless suffixed with `?` (nullable). `T` means `TIMESTAMPTZ` (absolute instant). `ID` means `BIGINT GENERATED ALWAYS AS IDENTITY`. `B` means `BIGINT`. `V(n)` means `VARCHAR(n)`. `now` means database default `CURRENT_TIMESTAMP`. These abbreviations are used only in the column specifications.
- `PK` is the primary key, `UQ` is uniqueness. Every tenant-owned table has `organization_id B` referencing `organization(organization_id)` with `ON DELETE RESTRICT`. Its primary key is `(organization_id, <identifier>)`, except `role_capability` as specified. The organization table is also subject to RLS.
- Every FK to another tenant-owned table includes the leading `organization_id`. All FK rows below list the remaining local and target columns. Unless specifically marked, deletion is `RESTRICT`. `NULL(column...)` denotes `ON DELETE SET NULL` on only the listed nullable reference columns; the tenant key and unrelated fields remain intact. `CASCADE` denotes dependent deletion. All referenced columns beyond a PK have explicit UQ constraints. Nullable composite references use `MATCH SIMPLE`. Ownership and identifiers are immutable, and FK updates use `NO ACTION`.
- **DB** denotes constraints enforced by PostgreSQL through types, nullability, keys, checks, indexes, RLS or grants. **APP** denotes logic enforced by trusted application services, with transactions/locks as required. Cross-row or time-dependent checks must not be modeled as ordinary `CHECK` constraints reading other rows or the current clock.
- Every status, type, channel and event code with an enumerated list uses a DB `CHECK` unless explicitly marked APP. Use normalized nonempty identifiers and nonnegative counters. All absolute intervals use the half-open convention `[start, end)` and `end > start` when both are present. Null end means indefinite. `updated_at` is maintained by the application.
- PostgreSQL CHECK accepts TRUE or UNKNOWN. Require mandatory operands using `NOT NULL` or explicit `IS NOT NULL` guards. Optional values use `value IS NULL OR predicate`; dependent timestamps use `child IS NULL OR (parent IS NOT NULL AND child >= parent)`. For paired values require either both null or both nonnull before comparing. For required conditional shapes, use an explicit boolean expression guaranteed true or false (or `CHECK ((expression) IS TRUE)`). Apply these rules to credential shape, nullable date bounds, consent, contact verification, claims and historical references; do not let UNKNOWN satisfy a required condition.
- Use PostgreSQL with column-list `SET NULL` support and `btree_gist` for subscription exclusion constraints. Retain pgvector in the target installation. Store encrypted templates as `BYTEA`; no persistent vector columns or similarity indexes. Select exact supported engine/extension versions before implementation (O03).

## 2. Table specifications

### 1. `organization`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | ID | PK |
| name | V(100) | |
| slug | V(100) | UQ |
| address | V(255) | |
| is_active | BOOLEAN | TRUE |
| created_at | T | now |
| updated_at | T | |
| deleted_at | T? | |

**DB:** Slug nonempty and normalized lowercase. Deleted organizations must be inactive. **APP:** Normalize and validate slug, prohibit new entry and delivery for inactive organizations, provision through the restricted onboarding path.

### 2. `role`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| role_id | ID | PK |
| name | V(50) | |
| description | V(255)? | |
| is_system_role | BOOLEAN | FALSE |
| created_at | T | now |

**DB:** UQ `(organization_id, name)`. **APP:** Seed Administrator, Receptionist/Operator, Authorized User and Visitor. Protect system roles and enforce delegation rules for all role and capability changes (section 4). Role removal requires reassignment of users first.

### 3. `role_capability`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| role_id | B | PK, FK → role.role_id CASCADE |
| capability_code | V(80) | PK |

**DB:** PK `(organization_id, role_id, capability_code)`. **APP:** Capability codes come from a versioned application allowlist. Initial codes: `manage_users`, `manage_roles`, `manage_locations`, `manage_devices`, `manage_access_plans`, `manage_subscriptions`, `manage_access_permissions`, `view_access_logs`, `view_audit_logs`, `manual_gate_control`, `manage_biometrics`, `view_notification_history`, `receive_security_alerts`. Only authorized delegation paths may mutate capability assignments. Platform provisioning authority is external to tenant roles.

### 4. `app_user` (User)

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| user_id | ID | PK |
| role_id | B | FK → role.role_id |
| first_name | V(100) | |
| last_name | V(100) | |
| username | V(100) | |
| email_encrypted | BYTEA? | |
| email_verified_at | T? | |
| phone_encrypted | BYTEA? | |
| phone_verified_at | T? | |
| is_active | BOOLEAN | TRUE |
| created_at | T | now |
| updated_at | T | |
| deleted_at | T? | |

**DB:** UQ `(organization_id, username)` on normalized usernames. A contact verification timestamp requires its ciphertext. Deleted users must be inactive. **APP:** One user belongs to one tenant and role. Search by authorized access to name, username or ID. Encrypt contact values using self-describing authenticated ciphertext envelopes, validate normalized email/E.164 phone before encryption, reset verification and invalidate affected notification opt-ins on change. Protect searchable fields with encrypted storage and restricted queries. Serialize security-sensitive user operations using the user row.

### 5. `location`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| location_id | ID | PK |
| name | V(100) | |
| address | V(255) | |
| time_zone | TEXT | |
| is_active | BOOLEAN | TRUE |
| created_at | T | now |
| updated_at | T | |

**DB:** UQ `(organization_id, name)`. **APP:** Validate IANA time zone (e.g. `Asia/Beirut`). Inactive locations deny entry. Time-zone changes are audited and evaluated for existing schedules.

### 6. `zone`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| zone_id | ID | PK |
| location_id | B | FK → location.location_id |
| name | V(100) | |
| description | V(255)? | |
| is_active | BOOLEAN | TRUE |
| created_at | T | now |
| updated_at | T | |

**DB:** UQ `(organization_id, location_id, name)`. **APP:** Inactive zones or ancestor locations deny entry. Retire and recreate entities for changes to their historical location hierarchy rather than silently moving recorded access locations.

### 7. `access_point`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| access_point_id | ID | PK |
| zone_id | B | FK → zone.zone_id |
| name | V(100) | |
| type | V(30) | |
| status | V(30) | `UNKNOWN` |
| is_active | BOOLEAN | TRUE |
| created_at | T | now |
| updated_at | T | |

**DB:** UQ `(organization_id, zone_id, name)`. Types `DOOR`, `GATE`, `TURNSTILE`. Statuses `UNKNOWN`, `OPEN`, `CLOSED`, `OPENING`, `CLOSING`, `FAULT`. **APP:** Status reflects the latest trusted hardware report. An inactive point denies entry. Preserve historical hierarchy on reassignment through retirement/recreation. Local safety remains independent of stored status.

### 8. `device`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| device_id | ID | PK |
| access_point_id | B | FK → access_point.access_point_id |
| name | V(100) | |
| device_type | V(30) | |
| serial_number | V(100)? | |
| firmware_version | V(50)? | |
| certificate_fingerprint | BYTEA? | |
| status | V(20) | `UNKNOWN` |
| is_active | BOOLEAN | TRUE |
| last_seen_at | T? | |
| registered_at | T | now |
| revoked_at | T? | |

**DB:** UQ `(organization_id, serial_number)` for nonnull values, global UQ on nonnull `certificate_fingerprint`, UQ `(organization_id, device_id, access_point_id)`. Fingerprint is 32 bytes for SHA-256. Types `TERMINAL`, `CAMERA`, `GATE_CONTROLLER`, `OBSTACLE_SENSOR`, `PASSAGE_SENSOR`. Statuses `UNKNOWN`, `ONLINE`, `OFFLINE`, `FAULT`. Revoked device must be inactive and revocation follows registration. **APP:** Verify proof of possession of registered device credentials (a fingerprint alone is insufficient), deny revoked/inactive devices, authorize only assigned point and device function. Private keys stay outside PostgreSQL. Passive devices may report via an authenticated endpoint. Reassign using retirement/new registration to keep historical compound FKs valid.

### 9. `user_credential`

Passkey fields from the earlier proposal are deferred. Password support and encrypted TOTP with strict counter replay protection are approved under D04/D15. This table lists the 0008 implemented fields. TOTP enrollment/verification and the planned factor binding/guards are specified in section 4.3. Recovery remains deferred and production settings are open under O02/O10/O11.

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| credential_id | ID | PK |
| user_id | B | FK → app_user.user_id CASCADE |
| credential_type | V(20) | |
| secret_hash | TEXT? | |
| mfa_secret_encrypted | BYTEA? | |
| mfa_key_ref | TEXT? | |
| mfa_last_counter | B? | |
| mfa_enrolled_at | T? | |
| failed_attempts | INTEGER | 0 |
| locked_until | T? | |
| created_at | T | now |
| last_used_at | T? | |
| expires_at | T? | |
| revoked_at | T? | |

**DB:** Types `PASSWORD`, `TOTP`, `RECOVERY_CODE`. Password and recovery-code rows require `secret_hash` and null MFA fields. TOTP rows require ciphertext/key reference and null `secret_hash`; enrollment and last accepted counter may be null before verified enrollment. Partial UQ `(organization_id, user_id, credential_type)` for unrevoked PASSWORD and TOTP rows, allowing multiple one-time recovery codes. Counters nonnegative, expiry after creation, revocation/enrollment/use at or after creation. **APP:** Argon2id password hashes with unique salts, parameter tuning and rehashing. Enforce approved credential-type policies, atomic rate limiting and credential revocation. D15 specifies encrypted TOTP seeds with external keys, verified enrollment and atomic counter replay rejection in development migration 0009. Generate high-entropy recovery codes, store only verifiers, consume once by revocation and audit recovery/reset if subsequently approved. Password and MFA transitions require current authentication or a separately verified recovery flow. Production MFA must be implemented and enforced before privileged sessions become available.

### 10. `auth_session`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| session_id | ID | PK |
| user_id | B | FK → app_user.user_id CASCADE |
| created_at | T | now |
| expires_at | T | |
| last_seen_at | T | |
| idle_expires_at | T | |
| authentication_method | V(30) | |
| mfa_verified_at | T? | |
| revoked_at | T? | |
| revocation_reason | V(100)? | |
| ip_address | INET? | |
| user_agent | TEXT? | |

**DB:** Legacy method `PASSWORD` remains valid. Migration 0010 admits `PASSWORD_TOTP` only with a populated MFA verification timestamp and filters administrator access to that method. `expires_at > created_at`, `created_at <= last_seen_at <= idle_expires_at <= expires_at`, MFA verification and revocation timestamps at or after creation. Revocation reason requires revocation. **APP:** Validate JWT signature, issuer, audience, expiration and session binding, and current user, organization, roles and session status on every privileged request. Set MFA verification only by successful server-side challenge. Enforce approved MFA freshness/step-up, session idle/absolute limits and appropriate browser token handling. A terminal fallback uses a point-bound entry request rather than a reusable dashboard session.

**DB (0011):** The private administrator eligibility query checks the current credential expiry and row state after acquiring the shared tenant authorization lock, including after a blocked transaction resumes. No schema columns or constraints change.

### 11. `auth_refresh_token`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| refresh_token_id | ID | PK |
| session_id | B | FK → auth_session.session_id CASCADE |
| token_hash | BYTEA | global UQ, 32 bytes |
| issued_at | T | now |
| expires_at | T | |
| consumed_at | T? | |
| revoked_at | T? | |

**DB:** Expiry follows issue. Consumption/revocation at or after issuance. Partial UQ `(organization_id, session_id)` where `consumed_at IS NULL AND revoked_at IS NULL`. **APP/DB:** Administrator refresh uses high-entropy opaque tokens and a tenant- and purpose-bound SHA-256 verifier. Under the shared tenant lock, 0010 consumes the exact current row before inserting a successor and clips expiry to idle, absolute and MFA deadlines. A consumed-token replay revokes the whole session and its token family. Expired tokens require fresh login. Retain spent hashes while the session remains valid to detect reuse. Raw tokens never persist in the database or logs.

### 12. `biometric_consent`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| consent_id | ID | PK |
| user_id | B? | FK → app_user.user_id NULL(user_id) |
| policy_version | V(50) | |
| policy_document_hash | BYTEA | 32 bytes (SHA-256) |
| purpose | V(100) | |
| collection_method | V(50) | |
| granted_at | T | now |
| expires_at | T? | |
| withdrawn_at | T? | |
| withdrawal_reason | V(100)? | |
| recorded_by | B? | FK → app_user.user_id NULL(recorded_by) |

**DB:** UQ `(organization_id, consent_id, user_id)`. Partial UQ `(organization_id, user_id, purpose)` for nonnull users where `withdrawn_at IS NULL`. Expiry after grant, withdrawal at or after grant, withdrawal reason requires withdrawal. Null user requires closed (`withdrawn_at IS NOT NULL`) consent. **APP:** Validate explicit consent, policy version, purpose, collection evidence and currentness. Close an old open record before renewal, including expired records, with an appropriate closure reason. Consent history may be retained according to policy, with identifying fields redacted when required. Synchronize consent mutations and recognition as in section 6.

### 13. `face_data`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| face_data_id | ID | PK |
| user_id | B | FK → app_user.user_id CASCADE |
| consent_id | B | FK → biometric_consent (see below) |
| embedding_encrypted | BYTEA | nonempty |
| encryption_key_ref | TEXT | |
| encryption_version | SMALLINT | > 0 |
| model_name | V(100) | |
| model_version | V(100) | |
| embedding_dimension | INTEGER | > 0 |
| template_revision | B | 1, > 0 |
| quality_score | REAL? | |
| registered_at | T | now |
| updated_at | T | |
| is_active | BOOLEAN | TRUE |

**DB:** FK `(organization_id, consent_id, user_id)` → `biometric_consent(organization_id, consent_id, user_id)` RESTRICT. Update timestamp at or after registration. **APP:** Verify active consent of the same user and purpose, model/dimension and quality range, finite normalized embeddings, correct key and authenticated ciphertext. Encrypt using a vetted AEAD implementation (recommended AES-256-GCM), external key references, unique nonces for each encryption key, authenticated tenant/user/template/model identity and a versioned format. Increment template_revision for any matching-relevant template change under the shared user lock. Delete superseded or withdrawn templates. Multiple templates per user permitted. Python matches only current, authorized templates within the authenticated tenant. No persistent raw images, plaintext embeddings or vector columns.

### 14. `access_plan`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| plan_id | ID | PK |
| name | V(100) | |
| description | V(255)? | |
| duration_days | INTEGER? | > 0 if present |
| price | NUMERIC(10,2)? | >= 0 if present |
| currency_code | CHAR(3)? | |
| is_active | BOOLEAN | TRUE |
| created_at | T | now |
| updated_at | T | |
| deleted_at | T? | |

**DB:** UQ `(organization_id, name)`. Price and currency both present or both null. Deleted plans must be inactive. **APP:** Validate currency and duration policy. Null duration permits indefinite plan assignments. Retire plans with dependent history. Payment processing remains outside current requirements.

### 15. `user_access_plan`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| user_access_plan_id | ID | PK |
| user_id | B | FK → app_user.user_id CASCADE |
| plan_id | B | FK → access_plan.plan_id |
| start_at | T | |
| end_at | T? | |
| status | V(20) | `ACTIVE` |
| assigned_by | B? | FK → app_user.user_id NULL(assigned_by) |
| assigned_at | T | now |
| updated_at | T | |

**DB:** Statuses `ACTIVE`, `SUSPENDED`, `REVOKED`. `end_at IS NULL OR end_at > start_at`. Exclusion constraint using `btree_gist`: organization, user, plan equal and `tstzrange(start_at,end_at,'[)')` overlapping, restricted to non-revoked rows, is prohibited. Null end is an unbounded range. **APP:** Validate finite-duration assignment and plan/tenant/user eligibility. Renewal appends a new nonoverlapping term, shortening/revoking a prior indefinite term transactionally where authorized. Scheduled/expired states derived by time. Current plan permissions apply to active assignments (subject to O07).

**Isolated API through 0015.** Step 49.1 uses the existing plan and term rows and the existing exclusion constraint. It computes fixed periods in elapsed UTC days, derives term state at read time, and protects explicit indefinite closure, successor insertion and audit in one transaction. Derived term state describes the subscription interval and stored status. Future entry authorization also checks the user, active plan, facility hierarchy, device and current grants. [Step 49 period and authorization contracts](DECISIONS.md#step-49-implementation-design)

### 16. `permission`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| permission_id | ID | PK |
| user_id | B? | FK → app_user.user_id CASCADE |
| plan_id | B? | FK → access_plan.plan_id |
| zone_id | B | FK → zone.zone_id |
| start_at | T? | |
| end_at | T? | |
| start_time | TIME WITHOUT TIME ZONE? | |
| end_time | TIME WITHOUT TIME ZONE? | |
| status | V(20) | `ACTIVE` |
| granted_by | B? | FK → app_user.user_id NULL(granted_by) |
| created_at | T | now |
| updated_at | T | |

**DB:** Statuses `ACTIVE`, `SUSPENDED`, `REVOKED`. XOR: `(user_id IS NOT NULL) <> (plan_id IS NOT NULL)`. If both absolute bounds present, end follows start. Both daily times null or both present and unequal; reject `24:00` in favor of midnight `00:00`. **APP:** Interpret daily hours in location time zone, support overnight intervals, and require current subscription for plan-derived grants. Check effective privileges when granting, changing or revoking permissions. Audit all changes. Expiry is derived at authorization time.

**Isolated API through 0016.** Step 50.1 manages grants on the existing rows. The internal evaluator combines current same-tenant user, facility, plan and subscription eligibility with half-open periods and local schedules. Administrative reads derive period state without changing stored status. Grant reductions and validity edits cancel only matched unacknowledged automatic entry commands within the audited mutation. [Step 50 eligibility and cancellation contracts](DECISIONS.md#step-50-implementation-design)

### 17. `access_log`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| access_log_id | ID | PK |
| user_id | B? | FK → app_user.user_id NULL(user_id) |
| access_point_id | B | FK → access_point.access_point_id |
| device_id | B? | FK → device (see below) |
| request_id | UUID | |
| occurred_at | T | |
| recorded_at | T | now |
| location_time_zone | TEXT | |
| result | V(20) | |
| reason_code | V(80)? | |
| authentication_method | V(30) | |
| liveness_result | V(20) | |
| user_anonymized_at | T? | |

**DB:** UQ `(organization_id, request_id)` and `(organization_id, access_log_id, access_point_id)`. FK `(organization_id, device_id, access_point_id)` → `device(organization_id, device_id, access_point_id)` RESTRICT. Results `GRANTED`, `DENIED`. Methods `FACE`, `PASSWORD`, `MANUAL`, `NONE`. Liveness `PASSED`, `FAILED`, `INCONCLUSIVE`, `NOT_APPLICABLE`. Denied requires reason; granted FACE requires PASSED; non-FACE requires NOT_APPLICABLE. Anonymized user reference must be null. **APP:** Record unknown attempts with null user and appropriate denial; validate trusted location and request timestamps, reason-code allowlist, and eligible identity/permission when granting. Location time zone is snapshotted; hierarchy retained for reporting. Keep decision and actuation outcomes separate. Allow controlled user-reference redaction only through deletion workflow.

**Isolated history (0021):** A restricted administrator read routine projects decision records under forced tenant RLS. It preserves a null user reference and identifies anonymized rows without joining current identities. The tenant, occurrence time and record ID index supports descending keyset pages. [Step 55 contracts](DECISIONS.md#step-55-implementation-design)

**Isolated statistics (0022):** The aggregate routine reads only tenant, occurrence time, point, method and result. It counts recorded decisions independently of subject identity in the requested reporting zone, with the existing time and point indexes narrowing the candidate interval. It creates no new table or hardware records. [Step 56 contracts](DECISIONS.md#step-56-implementation-design)

### 18. `gate_command`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| gate_command_id | ID | PK |
| access_point_id | B | FK → access_point.access_point_id |
| device_id | B | FK → device (see below) |
| access_log_id | B? | FK → access_log (see below) |
| face_data_id | B? | FK → face_data.face_data_id NULL(face_data_id) |
| biometric_consent_id | B? | FK → biometric_consent.consent_id NULL(biometric_consent_id) |
| face_template_revision | B? | > 0 when present |
| password_credential_id | B? | FK → user_credential.credential_id NULL(password_credential_id) |
| operator_session_id | B? | FK → auth_session.session_id NULL(operator_session_id) |
| requested_by | B? | FK → app_user.user_id NULL(requested_by) |
| command_id | UUID | |
| command_type | V(20) | |
| source | V(20) | |
| reason_code | V(80)? | |
| status | V(20) | `PENDING` |
| requested_at | T | now |
| expires_at | T | |
| acknowledged_at | T? | |
| completed_at | T? | |

**DB:** UQ `(organization_id, command_id)` and `(organization_id, gate_command_id, access_point_id)`. FK `(organization_id, device_id, access_point_id)` → device matching tuple RESTRICT. FK `(organization_id, access_log_id, access_point_id)` → access_log matching tuple NULL(access_log_id). Types `OPEN`, `CLOSE`, `STOP`; sources `AUTOMATIC`, `MANUAL`; statuses `PENDING`, `ACKNOWLEDGED`, `COMPLETED`, `FAILED`, `CANCELLED`, `EXPIRED`. Expiry after request; acknowledge/completion at or after request, completion at or after acknowledgment when both supplied. **APP:** Validate target controller, operator capability and mandatory reason for manual commands, and granted access-log reference for automatic entry opening. On creation require identifiable manual actor. A pending face-based entry command must store the exact matched template ID, consent ID and template revision; verify that all belong to the access-log subject and match on dispatch. Other commands have null face fields. Clear these references/revision when the command becomes terminal or consent/templates are removed. These references contain no biometric vector. Revalidate current authorization at dispatch, never execute expired commands, use authenticated point-bound command ID and deadline, track transitions and cancel pending commands on revoked access (section 6). Terminal history may retain commands whose identified actors or access-log references were later erased.

### 19. `gate_event`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| gate_event_id | ID | PK |
| access_point_id | B | FK → access_point.access_point_id |
| device_id | B? | FK → device (see below) |
| gate_command_id | B? | FK → gate_command (see below) |
| event_id | UUID | |
| event_type | V(40) | |
| severity | V(20) | |
| occurred_at | T | |
| recorded_at | T | now |
| error_code | V(80)? | |

**DB:** UQ `(organization_id, event_id)`. FK `(organization_id, device_id, access_point_id)` → device matching tuple RESTRICT. FK `(organization_id, gate_command_id, access_point_id)` → gate_command matching tuple NULL(gate_command_id). Events `GATE_OPENED`, `GATE_CLOSED`, `OBSTACLE_DETECTED`, `PASSAGE_DETECTED`, `GATE_FAULT`, `DEVICE_OFFLINE`, `DEVICE_ONLINE`, `EMERGENCY_EGRESS`. Severity `INFO`, `WARNING`, `CRITICAL`. **APP:** Accept events from verified devices or authorized backend monitors, deduplicate and validate event ordering/current state. Physical obstacle protection and emergency egress are independent of event persistence.

### 20. `audit_log`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| audit_log_id | ID | PK |
| actor_user_id | B? | FK → app_user.user_id NULL(actor_user_id) |
| actor_type | V(20) | |
| action | V(80) | |
| target_type | V(80) | |
| target_id | B? | historical reference, no FK |
| outcome | V(20) | |
| occurred_at | T | now |
| request_id | UUID? | |
| ip_address | INET? | |
| metadata | JSONB | empty object |

**DB:** Actor types `USER`, `SYSTEM`, `DEVICE`; outcomes `SUCCESS`, `DENIED`, `FAILURE`; metadata must be JSON object. Runtime grants restrict audit writes to append-only; read access restricted separately. **APP:** Record role/permission changes, enrollment/withdrawal, credential/session changes, failures, device/provisioning events, manual gate actions, notification consent, sensitive reads, deletion and retention. Validate target tenant, action and metadata allowlists. Historical target identifiers deliberately have no FK; redact identifiers/metadata as required. Privileged lifecycle service can redact/purge under approved policy, auditing the operation. No credentials, raw biometrics, contact values or unrestricted record snapshots.

**DB (0008):** Reserve successful SYSTEM actions `organization_provisioned` (organization target, original request UUID and initial administrator ID in new receipts), `initial_admin_enrollment_authorized` and `initial_admin_password_enrolled` (app_user target, approval UUID, original provisioning request UUID and database login). Restrictive policies limit insertion to the corresponding routine owners and protect these proof records from update/delete. The approval request UUID is globally unique among approvals; successful initial password enrollment is unique per organization. A partial lookup index supports the latest target approval. These actions contain no password hash or identity-challenge verifier. Future lifecycle policy must address erasure and replay prevention together before releasing this evidence.

**0009 delta (development and isolated testing):** capture exact inserted password credential ID/input profile in new 0008 enrollment receipts via a versioned routine replacement, preserve all existing receipt history and policies, and reserve activation actions through additive policies/checks and partial unique issuance/hold/activation indexes. The authoritative mutable activation state is in the private flow relation rather than audit metadata. Exact action/metadata contracts are in [Step43ActivationSpecification.md §6](Step43ActivationSpecification.md#6-audit-and-reserved-action-contracts).

**Isolated history (0021):** A separate administrator read routine returns allowlisted administrative actions and typed fields. Its worker cannot select raw metadata or IP addresses. Successful history reads append protected receipts in the read transaction. [Step 55 contracts](DECISIONS.md#step-55-implementation-design)

### 21. `notification_preference`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| preference_id | ID | PK |
| user_id | B | FK → app_user.user_id CASCADE |
| channel | V(20) | |
| event_type | V(40) | |
| is_enabled | BOOLEAN | FALSE |
| opt_in_at | T? | |
| opt_out_at | T? | |
| consent_revision | B | 0 |
| policy_version | V(50)? | |
| updated_at | T | |

**DB:** UQ `(organization_id, user_id, channel, event_type)`. Channels `EMAIL`, `WHATSAPP`. Events `SUBSCRIPTION_EXPIRING`, `SUBSCRIPTION_EXPIRED`, `SUBSCRIPTION_RENEWED`, `ACCESS_GRANTED`, `ACCESS_DENIED`, `SUSPICIOUS_ACCESS`, `SPOOFING_DETECTED`, `GATE_FAULT`. Nonnegative revision. Enabled requires opt-in, policy version and no subsequent opt-out (`opt_out_at IS NULL OR opt_in_at > opt_out_at`). **APP:** Explicit opt-in per event/channel, increment consent revision transactionally, audit opt-in/withdrawal history, verify contact and reset preference on contact change. Opt-out cancels queued jobs; re-opt-in does not re-enable old jobs. Administrative security alerts require current `receive_security_alerts` capability.

### 22. `notification`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| notification_id | ID | PK |
| user_id | B? | FK → app_user.user_id NULL(user_id) |
| user_access_plan_id | B? | FK → user_access_plan.user_access_plan_id NULL(user_access_plan_id) |
| access_log_id | B? | FK → access_log.access_log_id NULL(access_log_id) |
| gate_event_id | B? | FK → gate_event.gate_event_id NULL(gate_event_id) |
| channel | V(20) | |
| event_type | V(40) | |
| template_key | V(100)? | |
| consent_revision | B | |
| event_at | T | |
| status | V(20) | `PENDING` |
| created_at | T | now |
| sent_at | T? | |
| delivered_at | T? | |
| cancelled_at | T? | |
| provider_route | V(100)? | |
| provider_message_id | V(255)? | |
| attempt_count | INTEGER | 0 |
| next_attempt_at | T? | |
| claimed_until | T? | |
| claim_id | UUID? | |
| idempotency_key | V(255) | |
| last_error_code | V(80)? | |

**DB:** UQ `(organization_id, idempotency_key)`. Global UQ `(channel, provider_route, provider_message_id)` when routing and message ID are present; provider message ID requires route. UQ `(organization_id, notification_id, channel, provider_route)`. FK `(organization_id, user_id, channel, event_type)` → notification_preference matching UQ, RESTRICT. Channel/event codes as preference. Statuses `PENDING`, `PROCESSING`, `RETRY`, `SENT`, `DELIVERED`, `FAILED`, `CANCELLED`. At most one source nonnull. Active jobs (`PENDING`, `PROCESSING`, `RETRY`) require nonnull recipient and exactly one source of the appropriate event category. Nonnegative attempts/revision. Processing requires both claim fields; other statuses have neither. Pending/retry jobs require a due time. Sent and delivered states require `sent_at`; delivered requires `delivered_at >= sent_at`; cancelled requires `cancelled_at`. Timestamps follow creation. **APP:** Create with correct source and recipient (same user for personal notifications; authorized opted-in recipients for security alerts). Define stable occurrence-based idempotency key. Validate current preference revision, verified destination, organization/channel routing, recipient privilege and relevance immediately before every send. Use bounded lease claims and fencing by claim ID, retry/backoff, provider idempotency, and cancel queued jobs during opt-out/source deletion. Delivery may already be in flight at withdrawal; record its outcome without resending. Provisioned provider secrets, destinations and message bodies are external/transient; no biometric content.

#### Notification source and timestamp constraints (DB)

Use `num_nonnulls(user_access_plan_id, access_log_id, gate_event_id) <= 1` for every row. Require exactly one source and nonnull recipient for active jobs, and enforce the following mapping whenever a source is present (including historical rows):

| Event type | Allowed source | Application validation |
|---|---|---|
| `SUBSCRIPTION_EXPIRING`, `SUBSCRIPTION_EXPIRED`, `SUBSCRIPTION_RENEWED` | `user_access_plan_id` | Recipient owns the term; event corresponds to its expiry or renewal |
| `ACCESS_GRANTED`, `ACCESS_DENIED` | `access_log_id` | Recipient is the identified subject; result matches event |
| `SUSPICIOUS_ACCESS`, `SPOOFING_DETECTED` | `access_log_id` | Reason/liveness supports alert; recipient currently authorized for security alerts |
| `GATE_FAULT` | `gate_event_id` | Source is a gate fault; recipient currently authorized for security alerts |

Finalized jobs (`SENT`, `DELIVERED`, `FAILED`, `CANCELLED`) may have a null source or recipient after authorized redaction/purge. A surviving source must still match its event category. Use explicit null tests in these checks so a null source cannot satisfy an active-job condition through UNKNOWN. Never enqueue a historical orphan.

**Isolated runtime through 0032.** Preferences and destination verification use separate narrowly scoped services and secret-free protected receipts. A worker polls committed source records, inserts occurrence-based deduplication keys, claims due jobs under the tenant lock and records a durable handoff boundary after final eligibility revalidation. Unconfirmed handoffs remain ineligible for automatic retries. An authenticated provider receipt can reconcile an unknown outcome or preserve evidence for a cancelled in-flight job without reopening it. Production routing, provider assurance and retention remain approvals. The trusted reminder lead changes scheduling but preserves the existing advance occurrence hash derived from the term and its expiry. Pre-handoff revalidation can defer or cancel the existing job. A rescheduled job retains its original event_at for history and uses the live due time for handoff. Delivery uses an exclusive term-end boundary for advance reminders and bounded 24-hour catch-up. [Step 75 and 76 design](DECISIONS.md#step-75-proposed-design)

`event_at` represents the source occurrence or scheduled business event and may precede or follow `created_at` (e.g., advance expiry reminder). It is excluded from creation-order checks. `sent_at`, `delivered_at`, `cancelled_at`, when present, must be at or after creation. `sent_at` is required for SENT/DELIVERED; `delivered_at` requires nonnull `sent_at`, is at or after it, and is required for DELIVERED. `cancelled_at` is required exactly for CANCELLED; a cancellation may retain evidence of a provider acceptance already in flight. FAILED may have a send timestamp if the provider accepted and subsequently failed delivery. Pending/retry require `next_attempt_at >= created_at`; all other states clear it. PROCESSING requires both `claim_id` and `claimed_until`, with lease expiry after creation; all other states clear both fields. A lease's current validity is checked against fresh time by the worker. Provider event `occurred_at` may predate reception and may be null; `received_at` is the trusted ingestion timestamp. Reconcile callbacks that arrive out of order using validated provider evidence and permitted transitions; do not fabricate timestamps or reopen cancelled jobs.

### 23. `notification_delivery_event`

| Column | Type | Constraint/default |
|---|---|---|
| organization_id | B | PK, FK |
| delivery_event_id | ID | PK |
| notification_id | B | FK → notification (see below) |
| channel | V(20) | |
| provider_route | V(100) | |
| provider_event_key | V(255) | |
| delivery_status | V(30) | |
| occurred_at | T? | |
| received_at | T | now |
| error_code | V(80)? | |

**DB:** UQ `(organization_id, channel, provider_route, provider_event_key)`. FK `(organization_id, notification_id, channel, provider_route)` → notification matching UQ CASCADE. Channels as preference; normalized delivery codes `ACCEPTED`, `SENT`, `DELIVERED`, `READ`, `FAILED`, `BOUNCED`, `OTHER`. **APP:** Verify webhook signature and route before tenant resolution, match provider message ID to known job, deduplicate callbacks, map provider status without invalid regressions, retain only minimal normalized metadata. Never trust tenant identity supplied in callback payloads. Unknown/unmatched events follow controlled retry/reconciliation without guessing tenant.

## 3. Tenant-aware keys and row-level security

**DB:** Apply RLS with both `ENABLE` and `FORCE` on all 23 tables, including `organization`. Normal service policies compare the row `organization_id` to the transaction-local validated tenant setting, for both visibility (`USING`) and permitted writes (`WITH CHECK`). An absent, invalid or empty setting must fail closed. Explicit operation/role policies and table/column grants restrict credentials, biometrics, audit, role mutation and worker operations. Index tenant-leading FK columns. Use separate non-login ownership/migration roles. Routine runtime roles must be non-owners without superuser, `BYPASSRLS`, schema modification or broad maintenance privileges. Prevent ordinary callers from changing tenant ownership or protected identifiers.

**APP:** A tenant selection, URL slug, username, header, JWT claim, or request body is an input/hint until authenticated or validated by a dedicated trusted lookup. The backend controls the DB connection and parameterized queries. Custom PostgreSQL settings are mutable by a DB principal that can execute arbitrary SQL; RLS with a GUC is defense in depth against missing tenant filters, and depends on protecting credentials and preventing SQL injection. Never expose unrestricted SQL or the runtime DB connection to clients.

### 3.1 Tenant-context initialization

Every normal tenant-scoped operation begins a transaction, establishes context once through the trusted backend, uses the same connection and commits/rolls back. After validating identity and tenant authority, a reviewed routine on the primary calls the private `faceaccess.set_tenant_context(validated_id)` helper. It uses transaction-local settings with a stamp bound to the transaction ID and tenant, and rejects switching tenants within the same transaction. The restrictive policy treats missing, invalid or stale context as NULL. Connection pools still reset session state on reuse. The helper validates an ID's shape and scope in the transaction. Identity verification and the authority to select the tenant remain the caller's responsibility.

| Entry path | Trusted tenant resolution and authorization |
|---|---|
| Initial dashboard login | Resolve normalized organization slug using a narrow directory lookup. Slug selects a candidate tenant only. A restricted authentication service sets that candidate context for credential lookup, verifies password, current user/tenant and required MFA, and then issues session/JWT bound to the verified tenant/user. Generic responses and rate limits prevent account/tenant enumeration. The unauthenticated path cannot invoke general tenant APIs. |
| JWT API request | Validate signature, issuer, audience and token expiry before considering tenant/session claims. Set candidate context only in the restricted session-verification transaction, then validate session ownership/user, expiry/revocation, account and organization status. Establish context for authorized work; check current capabilities within the same transaction for privileged mutations. Reject mismatches or missing sessions. |
| Refresh request | Use a narrow lookup of the globally unique high-entropy token verifier (or trusted session locator) to resolve the candidate tenant. Set context, lock and validate session and token, consume/rotate atomically. Never accept a caller-provided tenant as sole proof. |
| Device/terminal | Verify TLS/device proof of possession against a narrow registered fingerprint/identity lookup. Set tenant from trusted registration, then recheck device/tenant status, point binding and function, including revocation. Terminal requests inherit this tenant; input username cannot change it. |
| Provisioning | Authenticate an externally managed platform operator/service with restricted onboarding authority, production MFA and audit. Migration 0007 uses a dedicated provisioning routine owner with narrowly scoped INSERT policies. Preallocate a fresh organization ID, initialize its transaction-local context and create the organization, protected roles, capabilities, inactive initial administrator and success audit atomically. Migration 0008 records a separate, expiring approval for that original administrator, and the authentication service independently verifies the intended identity before performing the restricted password enrollment. No general cross-tenant access for tenant administrators. |
| Initial administrator activation (0009) | D15 approved activation through the independently approved original onboarding subject and exact one-use private flow record. Candidate organization/flow locators and a verified purpose-bound digest are checked inside the tenant context; no general slug directory or pre-context RLS exception. The exact [activation contract](Step43ActivationSpecification.md) is approved for development and isolated tests. |
| Notification/retention workers | Authenticate a dedicated service identity. A restricted scheduler returns only eligible tenant identifiers or opaque job locators from trusted configuration/DB selection. Each job uses its own transaction with that tenant context, validates job ownership and allowed action, and never reuses caller-supplied tenant values. Retention uses a separately authorized role. |
| Provider webhook | Verify signature with trusted provider configuration, resolve provider account/route and message identifier through a narrow lookup returning the owning tenant/job; set tenant context and revalidate the mapping and state before processing. |

Bootstrap lookups run through narrowly granted, parameterized functions or service roles with explicit policies that allow only required lookup columns and operations independent of normal tenant context. For privileged security-definer functions, use fixed safe search paths, qualified names, restricted `EXECUTE` (revoke PUBLIC), non-login owners, explicit minimal RLS policies for the function role and audited access. No general-purpose cross-tenant query, no general RLS bypass. Authentication lookups return only minimal identity/credential verification material to the trusted auth service; directory lookups return no user data. Provisioning, scheduling and webhook lookup have separate permissions. Test each path against malicious identifiers, stale mappings, denied permissions and connection reuse.

D15 explicitly defers general dashboard/directory/session bootstrap implementation. Migration 0009 retains the original restrictive policies on all 23 application entities and uses the same predicate on the private flow relation. Narrow additive role-specific policies and new reserved-action protections apply. No change to ordinary RLS visibility/write rules or pre-context directory exception.

## 4. Authentication and administrative authorization

- **APP:** Argon2id parameter baseline: memory 19 MiB, iterations 2, parallelism 1; benchmark production and increase where practical. Keep unique salts in encoded hashes, optional pepper externally, and secrets outside logs. Apply bounded rate limiting across tenant, account, device/network and unknown account attempts, with generic errors and protections against denial-of-service lockout abuse.
- **APP:** JWTs are short-lived and signed with externally managed keys. Verify current server-side session each protected request and revoke sessions on logout, password reset, deactivation or privilege escalation-sensitive changes. Refresh tokens are random with sufficient entropy, stored as hashes; rotate atomically and reject replay. Browser flow uses appropriate secure HttpOnly cookies, CSRF defenses and TLS. Token handling must respect session expiration and revocation.
- **APP:** Terminal fallback uses authenticated point-bound device, protected TLS connection, secure masked password input, no caching/logging or saved passwords, bounded attempts and constant-shape error responses. Verify user/tenant and password; no dashboard token is issued from the terminal. Bind successful verification to a single short-lived entry request and run the same physical-access authorization, including rechecks before command dispatch. Password fallback operates without consent and after withdrawal.
- **APP:** Passkeys are postponed. Production administrative MFA is mandatory for privileged operations, including administrator/operator roles with privileged capabilities and platform provisioning. Sessions without a verified, sufficiently recent second factor cannot perform those operations. D15 selects encrypted TOTP and strict replay protection for initial activation; exact production parameters and recovery schema/policy remain open under O02. MFA enrollment/reset requires secure verification and auditing. Test recovery and session invalidation before release.
- **DB:** Tenant keys, role capability PK, restricted table/column grants and forced RLS enforce ownership and limit direct mutation surfaces. Administrative tables are writable only through the authorized service routines. No ordinary tenant actor can gain database-level privileges or change role/tenant context.
- **APP:** Require current authenticated role, verified production MFA and `manage_roles`/appropriate operation capability. Role creation/edit, capability addition/removal, user role assignment (including user creation, import, bulk update and invitation) and protected status changes use a single authorization path. Actor must be explicitly authorized to delegate each capability and target role; delegation set must be a subset of their current effective and delegable authority. A user cannot elevate their own role, grant authority beyond their scope, modify a role that confers more authority than they may manage, change protected roles/flags, alter platform permissions, or appoint peers/superiors except through an explicitly authorized platform process. Protect the last usable tenant administrator and prevent unauthorized removal/demotion. Apply equivalent checks to service endpoints and background operations. Serialize role/capability and user assignment validation/mutation using tenant administrative lock and current DB state; revoke affected sessions and audit before commit. Ordinary role edits never accept privilege claims from request payloads or stale JWT roles. See O11 for the detailed delegation hierarchy and bootstrap/recovery policy.

**Isolated implementation (0012):** No table, column or relationship changes. The private role administration routines revalidate the original activated Administrator, exact live MFA session and signed expiry under the tenant lock. All mutations require management capabilities and a five-minute half-open MFA freshness interval. Delegation is limited to the ten seeded codes other than manage_roles, manage_users and view_audit_logs, held by the actor; current and proposed roles must be strictly subordinate. Four seeded role definitions and Administrator memberships are protected. Custom roles use expected prior state for edits/deletion and can be removed only if unreferenced. Role assignment requires an active subordinate target. The routines check original administrator eligibility again before commit. Forced RLS, scoped grants/policies, Step 44 invalidation triggers and a legacy PASSWORD revocation helper atomically revoke affected session families. Protected typed audit receipts and a tenant/request success uniqueness index enforce audit and replay constraints. The isolated gateway validates JWT/HTTPS and request shapes; the database owns current authorization, mutation and audit atomicity. See the [detailed Step 45 contract](DECISIONS.md#step-45-implementation-design) and [consolidated isolated acceptance](../tests/database/README.md#step-452-consolidated-tenant-role-administration-acceptance). Acceptance passed through 0012, with actual lock races, expiry boundaries, session-family invalidation and rollback evidence. Management development completion approval and all production release requirements remain pending.

### 4.1 Credential resets and account recovery

- **APP:** Treat password reset, MFA reset/enrollment replacement, recovery-code issuance, account unlock/reactivation, recovery-contact change and session issuance as security-sensitive credential administration. Ordinary `manage_users` or role-edit permission alone is insufficient. Use an explicitly authorized credential-administration capability and the same protected role/delegation checks as role assignment. Verify the target's current effective privileges and tenant on every operation, including self-service, support endpoints, bulk operations and workers.
- An administrator cannot reset, recover, replace a factor for, or change the recovery destination of a peer, superior, protected administrator or user outside their delegable scope. Lower-privilege operators cannot create a password or replace MFA for a privileged account to impersonate it. Privileged recovery requires a separately authorized platform/credential recovery process with independent identity verification, fresh MFA for approving operators, separation of requester and approver, and audit evidence. Final approval and recovery method remain O02/O11 decisions. Protect the last usable administrator through that process.
- Self-service password changes require current password or a verified single-use, short-lived recovery challenge tied to tenant, account and purpose. MFA replacement requires a current verified factor or the approved independent recovery path; a password or newly changed contact alone cannot disable MFA. Verify recovery destinations independently, prevent enumeration and rate-limit attempts. Store only challenge verifiers in a restricted short-lived recovery store, avoid exposing credentials to administrators, and never let recovery supply role/capability changes or directly mint a privileged session.
- Serialize reset/recovery with role changes, authentication, factor verification and gate dispatch using the tenant authorization lock and target user row (sections 5–6). Re-read actor scope and target role after lock acquisition. Replace password credentials by revoking old rows and creating new ones atomically; revoke sessions, refresh tokens and outstanding recovery challenges, invalidate pending affected gate commands and audit before commit. MFA reset also revokes old factor/recovery codes. Require fresh password and valid MFA before production privilege use. Audit denied attempts; verify challenge consumption and concurrent reset/role-change races before production.

### 4.2 Initial administrator enrollment (0008)

- **DB:** The provisioning service can record a short-lived authorization for the inactive administrator created through onboarding. The independently restricted authentication service can consume that approval through a password-only routine. The approval and enrollment routine owners are distinct, non-login roles with narrow column privileges and tenant policies. Each operation requires a fresh READ COMMITTED transaction, takes the exclusive tenant authorization advisory lock and establishes the candidate tenant context through the private helper. The current active organization, undeleted inactive sole user, protected Administrator role and original provisioning audit must match. New receipts bind the returned administrator ID explicitly. Legacy 0007 evidence must match the original creation transaction timestamp for the organization, sole user, protected role and success audit. Creation timestamps are server controlled; ambiguous provenance is rejected.
- **DB:** Only the latest approval for the original subject and provisioning request can be used, within ten minutes of approval. Reissue requires a new unique UUID. Existing credential rows (including revoked credentials), prior successful enrollment, unrelated or expired approvals and cross-tenant references are rejected. A bounded canonical Argon2id v19 PHC envelope with a 16-byte salt and 32-byte digest is required, with memory 19456–262144 KiB, iterations 2–10 and parallelism 1–8. The initial password row and success audit are atomic. The routines cannot activate the user, modify roles or credentials, enroll an MFA factor or issue sessions or refresh tokens.
- **APP:** The provisioning service authenticates and authorizes the platform operator, requires production MFA and retains request correlation. The authentication service independently verifies the intended administrator using the approved short-lived, single-use identity challenge and secure delivery/storage flow, binds it to the exact tenant, user and approval, and generates the Argon2id hash with a unique random salt. Approval UUIDs are internal correlation identifiers, not user authentication credentials. The database verifies the approved handoff and envelope; the application must enforce verified identity, password policy and rate limits. Enrollment timing and hash-cost bounds are provisional under O10. D15 now approves the encrypted-TOTP activation direction; the exact identity proofing, activation specification and production settings remain to be approved, with recovery deferred. Keep the administrator inactive until the protected activation procedures are securely implemented and tested. Record failed attempts through the protected operational audit path without authentication material.

<a id="43-initial-administrator-activation-0009-planned"></a>

### 4.3 Initial administrator activation (0009)

**Conditionally approved for development and isolated testing.** The column-by-column contract, keys, guards, routines, audit metadata and operational behavior are in the [implementation specification](Step43ActivationSpecification.md). The physical [activation database diagram](Step43ActivationDatabase.drawio) ([PNG](Step43ActivationDatabase.png)) supplements the original 23-entity ER diagram. The [activation sequence](Step43ActivationSequence.drawio) ([PNG](Step43ActivationSequence.png)) shows how the workers and database cooperate.

| Object | Change |
|---|---|
| Private infrastructure `faceaccess_auth_internal.initial_admin_activation_flow` | One tenant-owned operational relation, PK (organization_id, flow_id), global UQ flow_id, same-subject FKs to password and factor credentials and tenant-aware FKs to original user/role and provisioning/enrollment receipts. All FKs RESTRICT for ordered future lifecycle cleanup. Owner faceaccess_owner, FORCE RLS with identical tenant predicate, explicit routine-owner grants. Authoritative challenge and browser-handle digests, proof/claim stage, credential IDs, deadlines, version, counters and terminal cancellation/consumption. Complete types, defaults, constraints and indexes in [specification §2](Step43ActivationSpecification.md#2-private-activation-flow-relation). |
| `user_credential` | Add nullable UUID mfa_factor_id (unique within tenant and mandatory only for TOTP), UQ (organization_id, user_id, credential_id) to support same-subject FKs, paired pending/enrolled TOTP shapes and immutable/verifier/counter/revocation guards. Preserve current partial unrevoked-factor uniqueness and all prior keys/FK actions. Refuse ambiguous legacy factors. |
| `audit_log` and existing password enrollment routine | Versioned replacement of 0008 enrollment body in the reviewed new migration records actual password credential ID and profile in future protected receipts, with only credential_id SELECT added to the existing definer. Legacy enrollment requires documented sole original credential proof and known profile; bind once and reject ambiguity. Add protected activation audit action policies, correlation/hold/activation unique indexes and typed metadata without altering existing policies/receipts. |
| `app_user` | Existing is_active/deleted_at/updated_at support the one-time original administrator activation. Scoped owner updates only is_active and updated_at after independent identity, exact password proof and first TOTP verification; current role and one-lifetime activation/hold markers rechecked. No generic reactivation or role change. |
| Other existing entities | All other columns/FKs/RLS remain unchanged. Session/refresh, directory/login, recovery and general credential management remain later work. |

**DB:** the flow row is the authoritative transactional state. All changes acquire the shared tenant advisory lock, bind current context and exact subject/flow, check current state/version, one-use claim ID and server deadlines. Cancellation/hold is durable, terminal state clears challenge/handle digests and claims. No claim takeover or old flow reissue. The factor confirmation, counter advance, account activation, flow consumption and protected receipt commit together or all roll back. No external flow-state dependency or new application entity. No session/token created.

**APP:** independent platform, password and MFA verifier workloads protect their own credentials and proof operations. Actual independent identity evidence, Argon2id and encrypted RFC 6238 verification are performed by those respective trusted services, not inferred from a database receipt alone. The specification bounds claim lifetimes, rate limits, KDF workload, failure/reconciliation and ciphertext identity binding, with separate production settings open. See [privilege detail](../database/PrivilegeMatrix.md#0009-activation-privileges) and [acceptance evidence](../tests/database/README.md#migration-0009-activation-acceptance).

## 5. Access and hardware semantics

- **DB:** The XOR constraint, composite FKs, known status codes, date and paired time bounds, subscription exclusion constraint, and command/event point bindings establish structural consistency.
- **APP:** Verify active organization, user, trusted device, point, zone and location. For direct grants require active permission; for plan grants require active plan and active current subscription. At least one valid grant for the target zone allows entry. A global user suspension, invalid identity or inability to verify authorization denies new entry. Revoking one grant leaves other valid grants effective. Administrative capability alone does not grant physical entry.
- **APP:** Use one authoritative current time, compare absolute instants using inclusive start/exclusive end, and convert to the location IANA zone for local daily windows. Null time pair means all day, start before end means same-day, start after end means overnight (`local >= start OR local < end`). Time-zone/DST policy needs approval; baseline matches actual local wall-clock times, both repeated occurrences apply and skipped local times never occur. Preserve location time zone in access logs and historical location hierarchy. Expiry is calculated on request; background jobs may update reporting/notifications but cannot determine eligibility alone.
- **APP:** Manual command requires current authorized operator, production MFA, target point, explicit reason and audit. Persist access decision and command with unique request/command IDs, revalidate before dispatch, authenticate transport, enforce deadlines and prevent replay at the controller. A lost acknowledgment is reconciled by ID/status, not by blindly repeating motion. Physical controller performs obstacle detection, safe closure and independent emergency exit. Deny entry if authorization cannot be verified, including outages; local emergency egress remains available. Offline logging uses minimal authenticated event buffering where feasible, with eventual deduplication.

### 5.1 Shared authorization and gate-command concurrency

**APP:** Use a single transaction-scoped tenant authorization lock (e.g., a dedicated PostgreSQL advisory lock namespace keyed by organization) for all mutations that can change entry eligibility or privileged manual authority, final decisions, and dispatch. This includes tenant/location/zone/point/device state, membership/role/capability, sessions/credentials, user state, plans, subscriptions, permissions and consent. Acquire it before user rows (ascending ID), credential/session, consent/template and command rows. All writers, provisioning and lifecycle jobs follow this order. Use bounded waits and retry only safe transactions. Read fresh committed state after acquiring the lock (READ COMMITTED or restart stale snapshots); never authorize from a prior snapshot. Measure contention against NFR01 and refine only with an equivalent tested serialization strategy.

Migration 0008 establishes the one-bigint advisory lock namespace with `pg_advisory_xact_lock(organization_id)` using positive organization IDs. The separate migration runner uses a two-integer key. Initial enrollment takes the tenant lock before validation and creation, without mutating the user row. All later security-sensitive writers and authorization routines must acquire the same tenant lock before any necessary user and dependent row locks. Newly allocated tenants in provisioning remain invisible until commit.

| Command origin | Initial authorization | Fresh revalidation before dispatch |
|---|---|---|
| Face automatic OPEN | Verified terminal, liveness, current template/consent and valid additive access grant | Lock subject, verify original template/consent/revision, device/point/hierarchy, current user, current effective grant and time boundaries |
| Password automatic OPEN | Verified terminal, secure rate-limited password verification tied to user and point, valid additive access grant | Lock subject, verify exact previously verified credential ID still belongs to user and is active, unrevoked and unexpired; check terminal/controller identity, point and all current access predicates. Credential reset or missing proof cancels command. No password is replayed or retained. |
| Manual OPEN/CLOSE/STOP | Authenticated operator with current `manual_gate_control`, verified production MFA, authorized target point and explicit reason | Lock actor and any affected subject, re-read the original session, current MFA freshness and role/capability, tenant, device/point/hierarchy and permitted operation. Deny expired/revoked session or lost authority. Manual entry without ordinary personal grant is an explicitly authorized operator override, with reason and audit; it never bypasses safety. |

At creation persist the decision and command atomically. For automatic password commands persist `password_credential_id` bound to the access-log subject. For manual commands persist `operator_session_id` bound to `requested_by`. Face commands persist their existing template/consent/revision binding. All other proof fields remain null. These are tenant-scoped FK references, not secrets. Application validates proof ownership/shape and clears proof references on finalization or erasure; missing reference on a pending entry command fails closed. Before deleting or revoking proof records, cancel any affected pending commands under the same lock. A changed or expired authorization cancels dispatch and requires a new decision. Recheck fresh time after lock waits, cap command deadline by proof, permission/subscription, session/MFA and device validity where applicable, and use a short maximum lifetime for every handoff.

Hold the shared lock through the bounded authenticated handoff to the controller, with unique command IDs, durable deduplication and expiry. A competing revocation that commits first prevents dispatch; a previously accepted command can only be cancelled where physically safe. On timeout/crash reconcile command ID and controller status before considering a retry; never repeat motion blindly. Transaction failure or unavailable authorization denies new entry. Local obstacle protection, safe closure and independent emergency egress continue without any database lock, network or authorization service. Audit decisions, cancellations and uncertain outcomes. Test simultaneous grant/revocation, password and MFA resets, role changes, device disablement and duplicate dispatch for all origins.

Migration 0026 implements the isolated command subset. It uses existing proof columns and a unique partial index for automatic `OPEN` commands by tenant and access log. Isolated expiry is half-open and bounded to two seconds and the original proof and authorization deadlines. A command targets one enrolled controller at the original point. The simulator routine repeats current eligibility checks under the tenant lock. Terminal states clear proof references and retain authorization and command history. Simulator acknowledgement is an audited database transition. Physical dispatch and movement remain separate. [Expiry and simulator contract](DECISIONS.md#step-62-proposed-design)

Migration 0027 adds an isolated manual authorization path. It persists the command with `requested_by` and `operator_session_id` and its protected audit receipt in the same transaction. The receipt reserves the tenant request UUID across cancellation and expiry. Manual commands use a two-second maximum bounded by the original JWT, live session and five-minute MFA window. Session revocation cancels pending manual commands, and terminal transitions clear the command's session reference. A separate simulator routine checks the verified target controller and point before acknowledging. [Manual command contract](DECISIONS.md#step-63-proposed-design)

Migration 0028 adds `gate_event.provenance`. Historical events default to `UNSPECIFIED`, and the restricted simulator writes `SIMULATED`. `GATE_STOPPED` represents a simulated stop. A protected unique start receipt binds an accepted command to simulation before its original deadline. The protected outcome receipt links that start to one event and one terminal transition. Unlinked simulated observations retain their verified controller and point without an access-decision link. [Simulation contract](DECISIONS.md#step-64-proposed-design)

Migration 0029 adds read-only gate history under separate privileges. Tenant/time and tenant/point/time indexes support descending keyset pagination. The protected read receipt stores a query fingerprint and final row key for each continuation page. Command projections preserve distinct acknowledgement and completion timestamps, and event projections preserve explicit provenance and nullable historical links. [Gate history contract](DECISIONS.md#step-65-proposed-design)

## 6. Biometric encryption and consent concurrency

**DB:** `BYTEA` ciphertext, tenant/user/consent triple FK, one open consent per purpose, positive model dimensions and RLS. These structural constraints prevent an inconsistent owner relationship. Current consent and authorization are transactional APP constraints.

**APP:** YuNet detects faces; SFace generates versioned embeddings. Validate liveness, select only the authenticated tenant's active and currently consented templates, decrypt in restricted process memory using external keys, and compare using the approved Python similarity metric. Apply calibrated thresholds and ambiguity checks. No persistent decrypted cache, raw face images or vector indexes. Any in-memory cache is tenant-keyed, bounded in lifetime, and subject to invalidation and final database verification. Keep pgvector installed as a reserved capability; benchmark representative tenant sizes before considering persistent vector matching.

### 6.1 Shared serialization protocol

All enrollment, replacement, template deletion, consent grant/withdrawal, user deactivation/deletion and final face-based authorization paths must acquire the tenant authorization lock from section 5.1 and the same per-user `app_user` row lock (`SELECT ... FOR UPDATE` under tenant RLS) before mutating or authorizing. Use the shared ordering across services. Use short transactions and retry deadlocks/serialization failures within bounded limits, failing closed on authorization failures.

1. Recognition may perform image capture and candidate computation outside the user lock. Its result is a provisional candidate containing tenant, user, template and consent identifiers plus observed template revision. No gate command is issued from that result alone.
2. In a fresh transaction lock the candidate user, then re-read current active user/organization, template identity and unchanged version, valid non-withdrawn non-expired consent, liveness result and all access predicates. Recompute or deny if template/version changes. Evaluate at a fresh authoritative time, not stale transaction-start time after a long lock wait. Serialize relevant permission, subscription, plan and point state changes with final decisions or use equivalent verified transactional revalidation. Persist grant and pending entry command atomically. A stale template/cache result cannot authorize entry.
3. Withdrawal acquires the same lock, closes consent, disables/deletes affected templates, cancels pending face-based entry commands for the affected user (linked through `access_log`), records audit evidence and commits atomically. All subsequent recognition checks must see closed consent or missing templates. Password-based grants remain available if independently valid. Invalidation after commit removes all tenant/user references from recognition worker caches; use durable reconciliation/re-read on reconnect so cache-message loss cannot restore authorization. The service promptly clears decrypted material and schedules required ciphertext/key cleanup under policy.
4. Before sending a pending face-based entry command, dispatcher acquires the same user lock, revalidates current consent/template and effective authorization, checks command state and deadline. Re-read the original template/consent identity and revision stored with the command, require all three to match the subject and current template, and cancel if that context is missing or changed. Hold the serialization boundary through the bounded command handoff. If withdrawal committed first, cancel/deny. If handoff completed first, withdrawal prevents future grants/dispatch, cancels pending commands and requests cancellation of any still-cancellable controller work. Commands already accepted by hardware may have begun safe physical movement; enforce short validity, idempotent controller IDs and safe cancellation rather than attempting unsafe reversal. Audit uncertain handoff outcomes and reconcile before any retry.

This protocol defines the order of concurrent withdrawal and authorization at the committed lock-protected decision and dispatch boundaries. The physical actuation boundary cannot be atomically rolled back by PostgreSQL. Validate cancellation, controller deadline and safe egress behavior with hardware tests (O14). Database-driven revalidation remains authoritative even while an application cache still contains an older candidate. Transaction/lock failure denies new entry.

## 7. Notification processing

- **DB:** Preference uniqueness and consent-state check, tenant/source/recipient FKs, active-job requirements, lease and timestamp checks, idempotency and provider receipt uniqueness. Restrict database roles for queue and delivery history.
- **APP:** Create one job per recipient/channel/event occurrence, use durable leases and bounded retry/backoff. Validate recipient ownership (including subscription recipient), current alert capability, tenant channel settings, verified destination, consent revision and event relevance. For opt-out, contact changes and send handoff, serialize on the same recipient/preference lock, re-read consent right before the bounded provider call, cancel queued or retry jobs during withdrawal and prevent stale workers from sending. An already submitted provider request cannot always be recalled. Idempotency keys and provider reconciliation limit duplicate sends after ambiguous timeouts; lease fencing prevents stale result writes. Provider failures stay outside entry authorization. Resolve destinations at send time. Official WhatsApp Cloud API/approved templates and email SMTP/API remain selected. Verify webhook signature using trusted route configuration, then apply idempotent state transitions; no raw webhook bodies or biometric data in delivery history.

## 8. Deletion, historical records and retention

The FK actions in the table specification were checked against dependent relationships at design level. Actual DDL creation, constraint testing and PostgreSQL deletion behavior remain pending integration verification. The retention service uses restricted permissions; historical logs are append-only for ordinary runtime operations.

### 8.1 User deletion workflow

In a tenant-scoped transaction lock the user, deactivate, revoke sessions/tokens/credentials and direct grants/subscriptions, close consent, delete templates, cancel pending entry commands and notification jobs, and audit. Eradicate contact/identity material per policy, immediately invalidate caches and enforce subsequent authorization denial. Retain history only where permitted. If hard-erasing the user, follow the ordered cleanup below.

| Dependency | Action and history outcome |
|---|---|
| Credentials; sessions → refresh tokens | Cascade on hard delete. Revoke first; remove all authentication secrets and token verifiers. |
| Direct permissions and user subscription terms | Cascade on hard delete. Revoke/close first; preserve permitted non-identifying audit history. Assignment/grant actor references in other retained rows become null. |
| Facial templates and biometric consent | Cancel pending face commands before deleting templates, and clear their face references/revision. Template deletion nulls command face_data_id. Delete templates first to remove the triple FK dependency. Close consent before nulling retained consent.user_id; anonymize recorded_by where required. Consent with active identifying subject cannot be retained as anonymous. |
| Access log | Preserve result/time/point, set user_id null and set `user_anonymized_at` during controlled cleanup (unknown-person logs never get a false erasure marker). |
| Gate command | Cancel pending user-related opens before redaction. Set requested_by null for erased operators; keep command outcome and point. Access_log relationship may be removed when history expires. |
| Notification preference and notification | Cancel active jobs for this recipient, and detach user_id from historical/finalized jobs before deleting preference or user. Composite recipient/preference FK is RESTRICT; null user bypasses the optional FK under MATCH SIMPLE and DB active-job check prevents orphan sends. Set-null action on subscription/access/gate-event sources requires cancelling active dependent jobs before source purge. Preferences cascade after detaching. Delivery events remain with retained parent job. |
| Audit log | Null actor references, redact target IDs and action-specific metadata/IP where required, retain permitted outcome/timestamp. Audit controlled erasure. |

Actively audit user deletion and distinguish removal of identifying data from logical deactivation. Soft deletion alone does not satisfy a requested erasure. Face withdrawal does not delete the whole user or invalidate independent password authentication.

**Isolated implementation (0013):** The approved Step 46.1 routines use the existing user, contact and dependent rows. Suspension blocks the account, revokes sessions and suspends active direct grants and terms. Reactivation changes account state only. Soft deletion is terminal, clears both contacts and verification, revokes credentials and own entitlements, closes consent and deletes dependent face templates under the tenant/user lock. Pending affected entry OPEN commands and active recipient jobs are cancelled atomically; finalized history, acknowledged work, shared plan grants and CLOSE/STOP states are preserved. Profile contact writes structurally validate a bounded versioned envelope and reset only the changed channel's verification/consent and outstanding jobs. The future application owns authenticated encryption and independent proof. Existing FKs, rows required for historical retention, all 23 table definitions and the prior migration history are preserved. The [Step 46 contract](DECISIONS.md#step-46-implementation-design) separates isolated database coverage from production erasure, hardware/provider, backend and retention requirements.

### 8.2 Other deletion paths and purge ordering

| Parent/source | Behavior |
|---|---|
| Role | RESTRICT if referenced by users; role_capability CASCADE only after reassignment. |
| Consent/template | RESTRICT consent deletion while any face_data references it; cancel affected pending commands and delete templates first, retain or erase closed consent according to policy. If either is erased, its gate command reference is set null. There is no cascade into gate history. |
| Plan | RESTRICT while terms/permissions reference it. Retire using status and retain history; remove dependent permissions and terms in authorized purge. |
| Location/zone/access point/device | RESTRICT where hierarchy, permissions, device bindings or historical events reference them. Retire and keep stable IDs/hierarchy for history. Purge descendants/history before physical deletion. |
| Term/access log/gate event | Cancel active notification jobs using source, then null only that source link on completed/cancelled rows. Cancel pending gate commands before purging referenced access log; earlier decisions survive as permitted history. |
| Gate command | Cancel/reconcile pending work first; gate event command reference becomes null, preserving event and point. |
| Notification | Cascade delivery events when parent is purged; no raw provider payloads. |
| Organization | RESTRICT. Deactivate first, stop entry, revoke credentials/devices, close consent and purge through ordered tenant-scoped maintenance. Purge delivery events/jobs, preferences, facial data/consent, credentials/sessions/tokens, permissions/terms, gate events/commands/access logs, audit history, devices/points/zones/locations/plans/users/roles in dependency order before organization deletion. Any still-retainable history requires keeping an inactive tenant identity until policy permits purge. A restricted platform maintenance audit receipt records completion outside the purged tenant, using minimal metadata and the approved platform retention policy. |

For composite set-null actions, clear only nullable local referencing fields, preserving `organization_id` and any point or channel still required. Deletion paths affecting history require dedicated lifecycle privileges and tests, including users with mixed roles (actor and subject), active jobs, source purge, shared plans, revoked consent and cross-tenant references.

### 8.3 Provisional retention schedule

| Category | Proposed policy for approval |
|---|---|
| Authentication images/probe embeddings | Transient processing; remove promptly after use |
| Registered face templates | Retain only while necessary and authorized; withdraw from use immediately and promptly erase ciphertext/keys as policy requires |
| Expired/revoked sessions | 30 days |
| Consumed refresh-token hashes | At least through session validity, then limited security retention |
| Access history | 12 months |
| Administrative audit logs | 24 months |
| Gate/device events and commands | 90 days, subject to parent/source retention dependencies |
| Notification jobs and delivery events | 90 days after terminal state; delivery event lifetime bounded by parent |
| Biometric consent evidence | Policy-defined |
| Encrypted backups | Proposed maximum 30 days |

These periods are provisional and subject to privacy/operational approval (O06). Automate audited retention and failure reconciliation. Backup restoration must reapply deletion, revocation and consent-withdrawal records before serving live traffic. Approve a secure lifecycle ledger/backup erasure approach in deployment design. Select per-template or equivalent key hierarchy for selective cryptographic erasure; deleting data encrypted with a shared surviving key cannot guarantee selective backup erasure.

## 9. Index and enforcement plan

Primary/unique/exclusion constraints supply their own indexes. Add tenant-leading indexes for composite FK references and query paths, avoiding redundant indexes. Proposed key query indexes (organization ID first):

| Table | Index columns after `organization_id` |
|---|---|
| app_user | last_name, first_name; role_id |
| location, zone, access_point, device | is_active; location_id; zone_id; access_point_id (respectively) |
| user_credential, auth_session, auth_refresh_token | user_id; user_id, expires_at; session_id (respectively) |
| biometric_consent, face_data | user_id, withdrawn_at; user_id, is_active; consent_id, user_id |
| user_access_plan | user_id, status, start_at, end_at; status, end_at; plan_id |
| permission | user_id, zone_id; plan_id, zone_id; zone_id |
| access_log | occurred_at DESC; user_id, occurred_at DESC; access_point_id, occurred_at DESC; device_id, access_point_id |
| gate_command, gate_event | access_point_id, requested_at/occurred_at; access_log_id or gate_command_id, access_point_id; device_id, access_point_id |
| audit_log | occurred_at DESC; actor_user_id |
| notification | status, next_attempt_at (partial pending/retry); user_id, created_at; user_id, channel, event_type; individual source IDs |
| notification_delivery_event | notification_id, channel, provider_route |

Index other actor FKs as appropriate for erasure. Benchmark with real query shapes and tenant distributions; large-table partitioning is a later design decision and must preserve uniqueness/FKs.

| Rule | DB enforcement | APP enforcement |
|---|---|---|
| Tenant isolation | Composite FKs, RLS, grants | Trusted initialization, verified user/device, capability authorization |
| Administrative escalation | Tenant keys, protected mutation grants | Delegation rules, MFA, concurrent capability recheck, audit, session revocation |
| Credential/session integrity | Unique and shape/date constraints | Argon2id, JWT verification, MFA, rate limits, refresh rotation and replay handling |
| Biometric consent | FK to same subject, unique open consent | Current consent, lock protocol, encrypted matching and withdrawal/dispatch cancellation |
| Permission and subscription | XOR, interval/time checks, exclusion constraint | Valid entitlement, active hierarchy, local schedules, expiry and grant precedence |
| Hardware | Tenant/point FKs, unique command IDs and state codes | Secure device identity, deadline/replay handling, safe local actuation and egress |
| Notifications | Preference UQ/checks, tenant/source FKs, idempotency and lease shapes | Current consent/recipient/provider validation, retries, callback signatures, in-flight reconciliation |
| Deletion and retention | FK actions, restricted writes, nullable history refs | Ordered cascade/redaction, task scheduling, erasure/cache/backup coordination |

## 10. Requirements traceability and acceptance

| Requirements | Database and service responsibilities |
|---|---|
| FR01–FR04 | app_user, role, face_data, biometric_consent, user and biometric management |
| FR05–FR07 | organization, location, zone, access_point, device |
| FR08–FR14 | access_plan, user_access_plan, permission, entitlement service |
| FR15–FR19 | face_data, biometric_consent, YuNet, SFace, liveness and access authorization |
| FR20–FR24 | device, access_point, gate_command, gate_event, local safety controls |
| FR25–FR28 | access_log, reporting/statistics and authorized search |
| FR29–FR31 | user_credential, auth_session, auth_refresh_token, role, role_capability, audit_log, dashboard APIs |
| FR32.1–FR32.6 | notification_preference, notification, notification_delivery_event, audit_log and asynchronous adapters |
| FR33–FR34 | Password-based terminal authorization, user_credential, biometric_consent, face_data, audit_log |
| NFR01–NFR02 | Benchmark latency (two seconds target) and recognition/liveness accuracy on representative deployments |
| NFR03–NFR04, NFR10 | Encryption, hashing, key/privacy controls, tenant FKs/RLS and verified authorization |
| NFR05–NFR09, NFR11 | Reliable modular services, scalable queries, usable fallback/dashboard, hardware compatibility, safe local egress |
| NFR12 | Queue isolation, verified webhooks, HTTPS, external provider credentials |

Before implementation is accepted, validate on a disposable supported PostgreSQL instance: all 23 tables and constraints; SQL attempts to cross tenants, including missing context and reused pooled connections; pre-auth bootstrap paths; role self-promotion and indirect escalation; password fallback and mandatory production MFA; concurrent refresh rotation and replay; consent enrollment/withdrawal vs recognition and command dispatch; overlapping terms and DST boundaries; user/tenant deletion with active notifications and retained history; deduplicated events and provider callbacks; failure/outage recovery and hardware safety. No runtime validation is claimed by this design document.

## References

- [PostgreSQL constraints and FK actions](https://www.postgresql.org/docs/17/ddl-constraints.html), [row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html), [explicit locking](https://www.postgresql.org/docs/17/explicit-locking.html), [date/time types](https://www.postgresql.org/docs/17/datatype-datetime.html), [configuration settings](https://www.postgresql.org/docs/17/functions-admin.html#FUNCTIONS-ADMIN-SET).
- [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [session management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), [MFA](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html), [cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).
- [pgvector](https://github.com/pgvector/pgvector) and [OpenCV YuNet/SFace](https://docs.opencv.org/4.x/d0/dd4/tutorial_dnn_face.html).

## Isolated Step 51 device implementation

Migration 0017 adds a positive `device.revision` and enforces immutable type and registration time alongside the original tenant and point bindings. A populated credential fingerprint remains immutable, including after terminal retirement. The private forced-RLS `faceaccess_auth_internal.device_enrollment` relation uses a tenant/device/point composite foreign key with RESTRICT and records one-use, expiring grant state. Its digest clears on consumption or cancellation. Keep the application table count at 23 and retain device records referenced by history. See the [Step 51 implementation design](DECISIONS.md#step-51-implementation-design) for isolation, enrollment, command cancellation and audit contracts.

## Isolated Step 52 biometric implementation

Migration 0018 reuses `biometric_consent`, `face_data` and `audit_log`. The unique immutable `face_data.template_binding_id` UUID is required for new isolated template inserts and participates in application AES-GCM associated data. Existing unbound rows remain structurally valid and ineligible in the isolated metadata projection. The bound-envelope constraint checks the SFace 2021dec profile, 128 dimensions, revision and envelope version 1 and 540-byte nonce/ciphertext/tag layout. Key custody and authentication of the ciphertext remain application duties.

Separate protected audit actions record subject evidence and consumed evidence, with uniqueness for replay prevention. The transactional routines enforce current eligibility, purpose, dates, exact binding and scoped cancellation under the existing tenant and user locks. Step 46 account deletion continues to close consent and delete templates. [Step 52 implementation design](DECISIONS.md#step-52-implementation-design)

Migration 0023 reuses those tables and locks for independently authorized synthetic enrollment. Protected evidence binds the tenant, subject, session identifier and deadline, exact consent and policy, and enrollment request. The success receipt identifies the consumed evidence by audit row ID. Tenant-scoped unique indexes enforce one successful receipt per request or evidence row. The encrypted template insert and success receipt commit atomically. No new application tables are introduced. [Step 58 implementation design](DECISIONS.md#step-58-implementation-design)

Migration 0024 adds two private camera-bound reads over the existing biometric tables under forced RLS. The snapshot returns up to 1,000 encrypted templates and a digest of the ordered eligibility and ciphertext bindings. A 1,001st eligible row returns capacity failure without templates. The revalidation read reacquires the tenant lifecycle lock through the live device verifier and returns a Boolean from a fresh eligibility check. AES-GCM authentication, plaintext validation and transient matching stay in the separate application custody process. [Step 59 implementation design](DECISIONS.md#step-59-implementation-design)

Migration 0025 uses the same locked recognition projection and existing effective-permission evaluator for isolated face decisions. A verified attempt appends an immutable tenant-unique audit receipt and one `FACE/PASSED` access-log row in the same transaction. Their request UUID identifies the recorded decision. Expired or stale attempts and repeated receipts yield no grant. The migration introduces no application tables or gateway interfaces. [Step 61 design](DECISIONS.md#step-61-proposed-design)

## Isolated Step 53 terminal password implementation

Migration 0019 keeps the 23 application tables and existing credential formats. It uses protected `audit_log` evidence for independent setup authorization, terminal credential provenance, attempt finalization and proof consumption. Unique indexes protect one-use evidence and receipt transitions. Enrollment, cooldown transitions, revocation and proof consumption share the established tenant and subject lock order. The terminal result and consumer are authentication-only. [Step 53 design](DECISIONS.md#step-53-implementation-design)

## Isolated Step 54 terminal access decisions

Migration 0020 keeps all 23 application tables and shares the Step 53 one-use proof receipt and lock order. An evaluated result persists in `access_log` with the verified user, terminal and point, validated location time zone and authoritative decision instant. The protected `step54_access_decision` audit action uniquely binds proof and decision. An invalid-zone denial records audit only. Proof consumption and records commit together. Dispatch and physical actuation remain separate. [Design](DECISIONS.md#step-54-implementation-design)

## Step 120 isolated operator extension (0033)

OPERATOR_PASSWORD_TOTP sessions require MFA at creation and expire within five minutes. They have no refresh row. The protected op120_setup receipt binds synthetic tenant, user, role, input profile and both credentials. Issuance records the session and binding fingerprint. Reads recheck that fingerprint under the tenant lock and write an op120_read receipt in the same transaction. Changing the bound credential revision invalidates access, including after a failed verification. Scope and revocation are separate from PASSWORD_TOTP. See the [privilege matrix](../database/PrivilegeMatrix.md#0033-operator-boundary).

### Step 121 disposable extension

[Migration 0035](../database/migrations/0035_isolated_lifecycle.sql) adds private lifecycle.state (one per organization), approval (request per organization) and admission (attempt per organization) under forced RLS. No change to the 23 application entities or deployed schema.

In the isolated cutover, authority_revision binds sessions, refreshes, proof audit records, enrollment and activation, command and queue rows to their issuing generation. Zero denotes unbound legacy data. A tenant profile edit never changes this authority. The cutover is absent from the normal install.

**Isolated 0035 rehearsal.** The private worker-generation relation binds the original login OID to a tenant revision. Seven existing relations acquire issuance revisions in the disposable cutover only. Historical receipts remain available to history readers. Proof consumers require the current transaction and matching revision. The 23 application entities are unchanged.
