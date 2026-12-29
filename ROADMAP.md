# FaceAccess — Development Roadmap

**Baseline:** 2026-12-21 — database architecture conditionally approved. See [decisions](docs/DECISIONS.md), [database schema](docs/DatabaseSchema.md) and [progress](PROGRESS.md).

The scope remains FR01–FR34 (including FR32.1–FR32.6) and NFR01–NFR12 in [Requirements.md](docs/Requirements.md). Dates and effort estimates remain to be agreed with the project manager. Each phase is complete when its acceptance criteria have been demonstrated.

## 2026-12-29 — Planned software recovery closed within isolated scopes

Management approved Package G local verification at `2022fea` and `caea23e`. All seven packages A–G are now approved within their recorded isolated scopes only. Owner-dependent practical verification is the current phase. No additional step receives completion credit. **147/180 (81.67%) approved, 33 outstanding.**
Use the [owner checklist](#owner-action-register) for outstanding evidence. Keep protected initial administrator delivery, ordinary lifecycle writes and all seven production switches disabled.

## Verified numbered checkpoint

The project manager confirmed Step 41 and 40/180 completed at development commit `9bb62cb` (secure organization provisioning). Step 42, the initial-administrator credential enrollment migration, has since been implemented and tested on a disposable cluster.

| Item | Verified status |
|---|---|
| Latest recovery counted toward completion | **Step 12 — UI/UX design** (`6a0511d`), local reconciliation only. Highest completed number remains 179. Step 180 remains partial. |
| Overall completion | **147/180 (81.67%), 33 remaining** |
| Next task | Await owner instructions for practical verification. No further recovery cycle authorized. |
| First recovery review including `f6acca1` | Step 12 approved. Partial evidence accepted for 121 `831c224` and `1a1677a`, 152 `9cc2bf1`, 156 `eac5b05` and 166 `7ba85b0`. |
| Management review including combined verification `ce1b3ba` | Approved locally for 176 `d3c1e73`, 177 `48debc6`, 178 `8af24b7` and 179 `2c8f107`. Partial evidence accepted for 180 `f043765`. |

The [original 180-step roadmap](docs/roadmap-archive-2026-12-21.md) is preserved as a historical reference. Its Steps 42–47 referred to constraints and indexes, data isolation, synthetic test data, database integrity testing, Python–PostgreSQL connection and backend architecture. The approved active scopes and evidence for Steps 42–80 extend the verified 40-step baseline to 79 completed steps. Individual earlier completions require their own evidence.

## Existing phase summary (historical planning view)

| Phase | Deliverables | Acceptance criteria | Status |
|---|---|---|---|
| 1. Requirements and architecture | Requirements, technology choices, initial diagrams, approved 23-table baseline | Decisions recorded, open issues tracked, requirements mapped | In progress, conditional approval |
| 2. Design alignment and development setup | Align diagrams after authorization, document tested Python 3.11.9, FastAPI, Uvicorn, PostgreSQL 17.12 and pgvector environment, establish reproducible configuration | Reproducible setup, no committed secrets, updated diagrams reviewed | In progress, initial environment and API tests confirmed |
| 3. Database and security foundation | Implement approved schema and migrations, tenant-aware keys, RLS, constrained provisioning, authentication, sessions, roles, MFA and retention workflows | Cross-tenant isolation, escalation prevention, concurrent token rotation, deletion and restore tests pass | Planned foundation complete for development and isolated testing through migration 0013. Implement remaining specialized routines alongside their backend features. Production gates remain open. |
| 4. Management and access control | Users, organizations, locations, zones, devices, plans, subscriptions, permissions, dashboard APIs | FR01–FR14 and FR29–FR31 demonstrated, including expiry and time-zone boundaries | Management approved Step 47 as the first backend feature. |
| 5. Biometrics and alternative access | YuNet, SFace, encrypted templates, consent lifecycle, tenant-scoped Python matching, secure terminal password flow, liveness | FR15–FR19, FR33–FR34 demonstrated, withdrawal race tests pass, NFR01 and NFR02 measured | Planned |
| 6. Hardware and access history | Simulated gate first, then ESP32 prototype, safe local control, physical event recording and reporting | FR20–FR28 demonstrated, duplicate/stale command handling, offline denial and independent emergency egress validated | Planned |
| 7. Notifications and dashboard | Email and official WhatsApp API, durable queue, opt-in history, signed webhooks, dashboard integration | FR31–FR32.6 demonstrated, tenant isolation, opt-out races, provider failures and retry tests pass | Planned |
| 8. Integration and production readiness | End-to-end tests, security and privacy review, operational runbooks, retention approval, deployment and recovery validation | All FR/NFR acceptance criteria met, administrative MFA enforced, hardware safety signed off, backup/restore and deletion tested | Planned |

## Step 43 design review and delivery sequence

**Architectural direction approved (D15). The detailed specification is conditionally approved for development and isolated testing.** The [independent review](docs/Step43SecurityReview.md) and [finalized implementation specification](docs/Step43ActivationSpecification.md) record the selected activation-first design, exact proposed contracts and resolution of the high findings at design level. The database enrollment milestone through 0008 is implemented and tested. The following items describe the approved activation-first direction and downstream work without assigning additional numbered steps.

| Sequence | Deliverable | Status / acceptance |
|---|---|---|
| Design review and specification | Review the actual RLS, enrollment and role boundaries, rerun 0001–0008, adopt approved reduced direction and finalize the exact original credential binding, private PostgreSQL flow relation, approval/proof isolation, schema and tests. | Review documented, direction approved and detailed implementation conditionally approved for development and isolated testing. |
| Restricted database foundation | Migration 0009 and its separate owner bootstrap preserve existing RLS and add one private flow relation, credential provenance, pending TOTP and atomic activation. | Implemented and exercised on disposable PostgreSQL 17.12. See the [acceptance record](tests/database/README.md#migration-0009-activation-acceptance) for remaining cases. |
| Application verification and activation | Connect the isolated platform, password and MFA workers to the reviewed database routines. Exercise the approved provider contracts and application boundaries. | Worker modules implemented with injected identity, key custody, admission and clock-health dependencies. Protected deployment integrations and outstanding acceptance remain pending. |
| Administrative sessions and recovery | Later general directory/login, password+MFA session/refresh, reauthentication, factor/password replacement, dual-control recovery and revocation flows. | Deferred from activation-first increment. Demonstrate production MFA across all privileged operations, protected delegation, token/counter replay and last-admin recovery. |

Management approved Step 43 as complete for development and isolated testing only, based on the consolidated A01–A13 and isolated V01–V08 evidence at `4575fce`. Production activation remains disabled. The project manager supplied the current activation task title. The recovered original roadmap used a different Step 43 title; the approved activation scope remains authoritative. All existing FR/NFR and production release gates apply.

### Step 43 numbered substeps

The Step 43.4 instruction approves subdivision for focused delivery. Substeps are tracked within Step 43 and the roadmap total remains 180. Acceptance IDs refer to the [test checklist](tests/database/README.md#migration-0009-activation-acceptance).

| Substep | Scope | Status |
|---|---|---|
| 43.1 | Design and independent review | Completed. D15 and the detailed specification were approved for development and isolated testing. |
| 43.2 | Migration 0009, role bootstrap and activation workers | Completed within the development implementation scope. |
| 43.3 | Migration lifecycle and privilege baseline (A01, A04) | Completed on disposable PostgreSQL 17.12. Reused A01 lifecycle evidence and completed the remaining A04 service ACL and context checks. |
| 43.4 | Credential schema and constraints (A02) | Completed on disposable PostgreSQL 17.12. |
| 43.5 | Flow schema and referential integrity (A03) | Completed on disposable PostgreSQL 17.12. |
| 43.6 | Remaining database behavior and audit coverage (A05–A13) | Completed on disposable PostgreSQL 17.12 through focused substeps 43.6a–43.6i. |
| 43.7 | Application and provider acceptance (V01–V08) | Completed for development and isolated testing. All three isolated delivery packages are recorded below. |

#### Step 43.6 acceptance subdivision

| Substep | Scope | Status |
|---|---|---|
| 43.6a | A05 Original credential receipt and legacy binding | Completed on disposable PostgreSQL 17.12, including prior verified genuine legacy evidence. |
| 43.6b | A06 Identity challenge and platform approval | Completed on disposable PostgreSQL 17.12, including prior verified concurrent redemption and cross-flow/issuance-limit evidence. |
| 43.6c | A07 Flow state, claims and budget | Completed on disposable PostgreSQL 17.12, including prior verified real expiry and password exhaustion evidence. |
| 43.6d | A08 Password-proof and pending factor | Completed on disposable PostgreSQL 17.12, including prior verified genuine crypto and claim-lifecycle evidence. |
| 43.6e | A09 First-counter activation | Completed on disposable PostgreSQL 17.12, including prior verified actual TOTP confirmation and atomic audit rollback evidence. |
| 43.6f | A10 Actual concurrent interleavings | Completed on disposable PostgreSQL 17.12 with separate authenticated connections, observed lock waits and actual crash/expiry recovery. |
| 43.6g | A11 Rollback and unknown commit | Completed on disposable PostgreSQL 17.12, including actual rollback, staged fault injection, interrupted connections and simulated lost commit responses. |
| 43.6h | A12 Cancellation/hold and cleanup | Completed on disposable PostgreSQL 17.12, reusing prior expiry/concurrency and FK evidence. |
| 43.6i | A13 Audit and role isolation | Completed on disposable PostgreSQL 17.12, reusing earlier generic audit and protected-evidence checks. |

The 43.6a–43.6i subdivision preserves all acceptance criteria and the 180-step total. Earlier evidence remains in the [acceptance record](tests/database/README.md#migration-0009-activation-acceptance). Database acceptance A01–A13 is complete. The isolated application and provider-fixture packages are complete. External assurance remains open.

#### Step 43.7 completion plan

**Status: Management approved the three-package structure for isolated development and testing.** Database acceptance A01–A13 and the recorded worker/crypto results carry forward. A dedicated isolated HTTPS application now integrates the protected enrollment, activation and local QR handoffs with the existing workers and database routines. The local runtime now uses distinct worker processes and PostgreSQL pools, private IPC and an MFA-only custody process. External provider assurance and deployment-level workload isolation stay open. The [43.7a evidence](tests/database/README.md#step-437a-isolated-approval-and-browser-run) records isolated V01–V02 and browser-facing V05 cases. The [43.7b evidence](tests/database/README.md#step-437b-isolated-runtime-run) records isolated V03–V06 and the workload portion of V07. The [V01–V08 checklist](tests/database/README.md#actual-application-and-security-acceptance-required-before-activation-memberships-are-enabled) and [activation specification](docs/Step43ActivationSpecification.md) remain authoritative. The [consolidated acceptance report](tests/database/README.md#consolidated-application-acceptance-v01v08) maps each criterion to isolated evidence and external release gates. Management approved the isolated development evidence and counted Step 43 once. External provider requirements remain open.

| Criterion | Evidence to reuse | Acceptance work by criterion |
|---|---|---|
| V01 Identity and approval | A05–A06 exact original receipt and legacy binding, tenant and challenge checks, distinct operator references and replay denial. The worker ran with a synthetic identity and delivery fixture. | Wire the initial enrollment and activation approval handoffs to an isolated IdP and independent identity/appointment and delivery fixtures. Verify actual operator authorization, fresh MFA, distinct stable identities and denial of self-approval, unverified destinations, invalid legacy attestation and mismatched applicant/tenant/request/credential at the application boundary. Verify evidence minimization and fail closed on verification or delivery failure. |
| V02 Tokens and browser handoff | CSPRNG token and canonical digest helpers exist. Worker and A06–A08 evidence covers one-use redemption, wrong tenant/challenge, rotation and stale handles. A11 covers simulated response loss and reconciliation. | Add independent encoding/digest vectors and malformed token, wrong purpose, flow and tenant cases where unverified. Wire protected TLS browser delivery with POST, an activation-only Secure/HttpOnly/SameSite=Strict cookie, origin/CSRF checks, expiry and no-store handling. Test committed rotation, cleanup and absence of tokens in URLs or diagnostics. Exercise real boundary delivery loss and reconcile or close/reissue without redisplay or replay. |
| V03 Password and resource bounds | Genuine Argon2id unique salts, NFC and exact-profile behavior, wrong-password and excessive-cost denial. The worker already has a real dummy hash and performs verification between database calls. | Use the existing helpers for the protected original enrollment/verifier path. Fill uncovered canonical PHC, weak or malformed envelope, request bounds and single-profile/legacy cases. Measure admitted unknown/ineligible versus wrong-password outcomes and timing with the real dummy path. Benchmark provisional and maximum admitted costs under concurrent workers, enforce bounded queue/CPU/RAM and instrument release of the database transaction before KDF. |
| V04 Admission and restart | A06–A07 and A10–A13 cover database budgets, saturation, lock progression/reset, reissue, stale claims, crash/expiry and no fabricated rows. An injected admission interface exists. | Wire trusted source attribution and shared source/tenant/global admission and worker capacity before DB/KDF. Test spoofed ingress, shared limits across instances, unknown requests, limiter and DB outage, actual isolated worker/DB restarts with durable counters and stale claims, and conservative recovery after limiter state loss. Retain PostgreSQL as the authoritative flow store. |
| V05 Encrypted TOTP and QR | Real AES-GCM/fixture custody round trip, binding and tamper rejection, A02/A08 envelope shape, one-time factor setup and A11–A12 outage/closure and cleanup. | Verify independent v1 envelope/AAD vectors, seed/DEK/nonce/factor generation and remaining key-reference/provider denial cases. Wire isolated KMS/HSM custody with MFA-only wrap/unwrap. Render a local no-store QR once after commit and verify no third-party request, redisplay or late use after abandonment and cleanup. |
| V06 TOTP proof and clocks | RFC vector, wrong code and genuine concurrent counter verification/replay refusal. A09–A10 verify database counter windows, exact factor/fingerprint binding and lock serialization. | Extend library-level boundary coverage for current/prior, future/older and ambiguous codes where unverified. Wire trusted worker/DB time health, test drift and rollback and age a real verifier result out of the counter window during an observed tenant lock wait. Verify the protected boundary accepts the code as the proof input and derives its own counter and factor fingerprint. |
| V07 Isolation and logging | A04/A13 database roles, routine/column ACLs, protected audit metadata and credential isolation. A11 verifies SQL diagnostic redaction and transactional failure behavior. | Run separate authenticated platform/password/MFA processes and pools with scoped secrets, KMS identity and authenticated transport. Probe work across authorities, peer credentials, arbitrary SQL and cancelled flows at the workload boundary. Inspect HTTP, worker, SQL, telemetry, audit and test output for secret/PII redaction. Reuse group-specific fault runs for fail-closed audit, KMS, IdP, DB and limiter coverage. |
| V08 Integrated activation | The worker fixture runs genuine enrollment hashing, challenge, password and TOTP to one activation on isolated PostgreSQL. A05 and A09–A12 establish original binding, atomicity, cancellation races, expiry, restart-related stale work, rollback and recovery of known outcomes. | Drive one protected end-to-end path from independent initial enrollment through activation and verify exactly one active original subject, confirmed factor and receipt with no session, JWT, refresh token, dashboard access or gate admission. Map cancel/hold/expiry at every stage, stale results, uncertain commit, restart, and replacement/role drift to prior evidence and focused tests at the new boundaries. Cite existing database cases for unchanged behavior and exercise failures where the new orchestration could alter their outcome. |

| Approved substep | Work package and exit evidence | Estimate |
|---|---|---|
| 43.7a | Approval, protected browser and QR handoffs. Integrate isolated identity/proof/delivery, original enrollment handoff, activation routes and one-time local QR response using existing worker contracts. Record V01–V02 and browser-facing V05 evidence. Isolated implementation and focused tests passed with the local custody fixture. External assurance remains open. | 3–5 engineer-days |
| 43.7b | Verification, admission and runtime isolation. Finish V03–V04 and V05–V06 provider/verifier checks, and establish the V07 separated worker transports, pools and scoped credentials. Run the KDF/load, clock, shared limiter and outage checks against the same isolated deployment. The isolated [43.7b run](tests/database/README.md#step-437b-isolated-runtime-run) passed. Provider and production deployment approvals stay open. | 3–5 engineer-days |
| 43.7c | Integrated acceptance and review. Close V07 transport/redaction/failure coverage and execute V08 through the actual protected interfaces. Record the evidence for each V identifier, any remaining blocker, and submit the acceptance record to management. Isolated acceptance passed. Development completion approved for isolated scope. External provider evidence remains open. | 2–3 engineer-days |

**Delivery budget:** 8–13 engineer-days of implementation, isolated tests and evidence review, assuming usable test services, existing worker interfaces and no unexpected defects. This excludes provider access lead time, management decisions and production rollout. Target one reviewed commit per work package, including code, focused tests and documentation. Reuse the disposable harness, fixture identities, failure helpers and earlier acceptance records. Run the changed boundary tests for each package and one integrated acceptance pass in 43.7c. Repeat affected baseline checks if a change invalidates their evidence.

| Dependency | Isolated acceptance input and blocker | Separate production gate |
|---|---|---|
| Platform IdP, proof and delivery (O11) | Management must approve an isolated IdP or equivalent test instance with distinct operator accounts and fresh/stale MFA evidence, a synthetic sponsor/applicant and legacy-attestation source, and a protected test delivery channel. Until available, V01 provider assurance, V02 delivery and V08 independent enrollment stay open. | Select the production IdP, evidence and freshness policy, approved channel and governance for holds, attestation, reconciliation and retention. |
| KMS/HSM and time source (O02/O05) | Need an isolated custody endpoint or equivalent policy-capable sandbox with distinct principals, allow/deny and unavailable cases, and controllable clock-health evidence for worker and database time. A local AES-GCM fixture covers crypto behavior only. Missing dependencies block affected V05–V07 and V08 results. | Approve production wrapping realm and envelope limits, IAM, rotation/restore, authenticator interoperability, trusted time and MFA/phishing-risk policy. |
| Trusted ingress, shared admission and separated workers (O03/O10/O14/O15) | Need an isolated TLS/browser setup, shared admission across worker instances, authenticated internal channels, separate DB pools and representative compute to measure maximum KDF admission. Missing environment blocks the affected V02–V04 and V07–V08 tests. | Approve production TLS, secrets and network/RBAC configuration, dependency pins, worker budgets, KDF/limiter/clock calibration, alerts, and restore and regression evidence on the deployment profile. |
| Evidence and release (O06 and D15) | Use synthetic subjects and test-only memberships, disposable PostgreSQL, and protected minimal diagnostic evidence. Unresolved isolated security criteria stay in Step 43.7. | Approve proof/audit/identity data retention and erasure, secure restore and operational procedures. Production memberships and activation remain disabled pending approval. Existing later login, session, recovery and deployment gates remain in force. |

For planning, allow a further **3–6 engineer-days** for Step 43-specific production profile validation and operational review after provider selection and environment access. That estimate excludes procurement, policy approvals and later authentication/recovery features. Isolated results close only the corresponding acceptance assertions. Production sign-off and access enablement remain separate decisions.

## Step 44 — Administrator Login with MFA and Revocable Sessions

**Design approved for isolated development. 44.1 implemented and smoke-tested. 44.2 isolated acceptance passed. Management approved Step 44 development completion.** This follows D15 and the existing authentication sequence. See the [implementation design](docs/DECISIONS.md#step-44-implementation-design). The historical Step 44 title differs; the approved login scope remains authoritative.

Design a tenant-scoped login for activated administrators using the bound Argon2id password and a fresh verified TOTP proof. Specify least-privilege lookup and verification, then issue short-lived JWTs backed by revocable sessions and rotating refresh tokens. The proposed acceptance should cover tenant and credential binding, MFA replay, concurrent refresh and reuse, revocation, and denial after account or role changes. Preserve the separation between activation and login. Recovery, credential replacement, production activation and gate authorization remain separately governed.

**44.1** implemented the isolated login and session path in 0010 and passed the [focused smoke check](tests/database/README.md#step-441-administrator-login-smoke-check). **44.2** passed the [consolidated acceptance suite](tests/database/README.md#step-442-consolidated-administrator-login-acceptance) on PostgreSQL 17.12 after the 0011 credential-expiry correction and malformed-cookie handling. Management approved Step 44 for development and isolated testing on 2026-12-22 at checkpoint `b3e9ebb`. Production gates remain in force. Overall progress is 43/180.

## Step 45 — Tenant Administrative Authorization and Role Management

**Scope and design approved by management for isolated development. Step 45.1 implemented and passed focused checks. Step 45.2 consolidated isolated acceptance passed. Management approved Step 45 development completion.** The historical Step 45 title differs; the approved role administration scope remains authoritative. The [implementation design](docs/DECISIONS.md#step-45-implementation-design) builds on the verified Step 44 administrator session and D08/O11 authorization rules (FR01, FR30 and FR31).

| Substep | Scope and acceptance | Status |
|---|---|---|
| 45.1 | Implement the isolated role and capability read/write contracts, restricted role assignments, protected role and last-administrator safeguards, fresh MFA checks, locked authorization, session-family revocation and audit. Reuse existing tables, RLS, Step 44 login/session infrastructure and protected browser controls. Run focused implementation checks. | Implemented with bootstrap 08 and migration 0012. [Focused checks passed](tests/database/README.md#step-451-tenant-role-administration-smoke-check) on disposable PostgreSQL 17.12 and loopback HTTPS. |
| 45.2 | Run one consolidated disposable PostgreSQL and isolated HTTPS acceptance package covering positive operations, least privileges, cross-tenant denial, delegation, protected roles, MFA expiry, concurrency, revocation, audit/rollback and Step 43–44 compatibility. Submit development completion for management review. | [Consolidated isolated acceptance passed](tests/database/README.md#step-452-consolidated-tenant-role-administration-acceptance) on PostgreSQL 17.12. Management approved isolated development completion. |

The substeps count once toward the original 180-step total after acceptance and management approval. Privileged operator authentication, protected administrator appointment/recovery, broader user onboarding and production deployment retain their existing pending status.

## Step 46 — Tenant User Management Database Routines

**Management approved the scope and design for isolated development. Steps 46.1 and 46.2 passed database verification. Management approved Step 46 completion for development and isolated testing.** The historical Step 46 title differs; the approved user management database scope remains authoritative. The user-management routines build on the 23 application tables, forced RLS, provisioning, authentication and role administration through 0012. The [database design](docs/DECISIONS.md#step-46-implementation-design) covers FR01, FR02 and FR30.

| Substep | Scope and acceptance | Status |
|---|---|---|
| 46.1 | Database implementation of restricted user creation, bounded list/search, profile and encrypted-contact contracts, suspension/reactivation, soft deletion, protected role assignment, dependent invalidation and atomic audit. Reuse the existing tenant lock, role/session checks and table schema; add only reviewed routines, grants and policies. Run focused database checks on a disposable cluster. | Implemented with bootstrap 09 and migration 0013. [Focused checks passed](tests/database/README.md#step-461-tenant-user-management-smoke-check) on disposable PostgreSQL 17.12. |
| 46.2 | One consolidated database acceptance package covering operations, least privilege, protected identities, ciphertext and verification boundaries, lifecycle/history constraints, actual concurrency, session/access invalidation, rollback/redaction and prior migration compatibility. Submit development completion for management approval. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-462-consolidated-tenant-user-management-acceptance). Management approved development completion. |

The original 180-step total is preserved. The two substeps count once after acceptance and management approval. The tested contracts support subsequent functional backend integration. General credential enrollment/recovery, operational contact verification, full retention/erasure, facilities, entitlements, device, biometric and notification services and production deployment retain their separate approval and acceptance requirements.

## Step 47 — Tenant User Management Backend API

Management approved the scope. The historical Step 47 title differs; the approved backend API scope remains authoritative. The implementation design covers authenticated user creation, list/search, profile and lifecycle operations, role assignment and encrypted contacts using Steps 44–46. Independent contact verification retains its own approval and acceptance. [Step 47 implementation design](docs/DECISIONS.md#step-47-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 47.1 | Backend implementation with typed FastAPI routes, restricted worker access, encrypted contacts and focused checks. | Implemented. [Focused HTTPS and PostgreSQL checks passed](tests/database/README.md#step-471-tenant-user-management-https-smoke-check). |
| 47.2 | Consolidated API acceptance through isolated HTTPS and disposable PostgreSQL, with results submitted for completion approval. | [Passed](tests/database/README.md#step-472-consolidated-tenant-user-management-api-acceptance). Management approved Step 47 completion for development and isolated testing. |

## Step 48 — Tenant Facilities Management API

Management approved the scope. The recovered roadmap lists environment configuration at historical Step 48 and facility APIs later. Reuse tested configuration and the existing administrator API infrastructure. Deliver location, zone and access-point creation, search, edits and safe deactivation (the facility portions of FR05–FR07). Preserve history, enforce inherited entry denial and protect independent emergency egress. [Step 48 implementation design](docs/DECISIONS.md#step-48-implementation-design)

Device enrollment, entitlement and schedule management, physical gate control and production deployment retain their existing requirements. Existing activation, login, role and user APIs are reused.

| Substep | Deliverable | Status |
|---|---|---|
| 48.1 | Restricted database routines, protected audit, FastAPI endpoints and focused isolated checks. | Implemented with migration 0014 and bootstrap 10. Management approved isolated development. [Focused checks passed](tests/database/README.md#step-481-tenant-facilities-https-smoke-check). |
| 48.2 | Consolidated HTTPS and PostgreSQL acceptance with history and egress checks. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-482-consolidated-tenant-facilities-api-acceptance). Management approved Step 48 completion for development and isolated testing. |

## Step 49 — Tenant Access Plans and Subscriptions API

Management approved the scope. Historical Step 49 was Database models. Reuse the implemented schema and advance the access-plan and subscription APIs from historical Steps 64–65. Deliver tenant-scoped plan management, assignment and subscription creation and renewal (FR08–FR10). Preserve term history, prevent overlap of non-revoked ranges and derive expiry at read time. [Step 49 implementation design](docs/DECISIONS.md#step-49-implementation-design)

Permission grants and schedules, device enrollment, entry decisions and physical gate control retain their own requirements. Existing user and facility APIs supply the references for later permission and entry work.

| Substep | Deliverable | Status |
|---|---|---|
| 49.1 | Restricted database routines, protected audit, typed FastAPI endpoints and focused isolated checks. | Implemented with migration 0015 and bootstrap 11. Management approved isolated development. [Focused checks passed](tests/database/README.md#step-491-access-plans-and-subscriptions-https-smoke-check). |
| 49.2 | Consolidated HTTPS and PostgreSQL acceptance, including validity boundaries, concurrent renewals, retirement and rollback. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-492-consolidated-access-plans-and-subscriptions-api-acceptance). Management approved Step 49 completion for development and isolated testing. |

## Step 50 — Tenant Access Permissions and Schedules API

Management approved the scope. Historical Step 50 covered request and response schemas. Reuse existing API conventions and advance the permission management feature from historical Step 66. Cover FR11–FR14 with direct and plan-based grants, temporary and permanent schedules, and protected lifecycle operations on the existing tables. [Step 50 implementation design](docs/DECISIONS.md#step-50-implementation-design)

Keep additive grants and default denial. Step 50 covers administrative configuration and isolated schedule verification. Live entry authorization, device enrollment, physical gate control and emergency-egress hardware acceptance retain their existing requirements.

| Substep | Deliverable | Status |
|---|---|---|
| 50.1 | Restricted database routines, typed FastAPI endpoints, protected audit and cancellation, and focused isolated checks. | Implemented with migration 0016 and bootstrap 12. Management approved isolated development. [Focused checks passed](tests/database/README.md#step-501-access-permissions-and-schedules-https-smoke-check). |
| 50.2 | Consolidated HTTPS and PostgreSQL acceptance including schedule boundaries, dependencies, concurrency and rollback. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-502-consolidated-access-permissions-and-schedules-api-acceptance). Management approved completion for development and isolated testing. |

## Step 51 — Tenant Device Management and Secure Enrollment

**Management approved the scope and design for isolated development.** Historical Step 51 was Database repositories. Reuse the existing restricted database integration and advance the enrollment foundation for historical Step 137, Secure device authentication. Preserve the original 180-step numbering. [Implementation design](docs/DECISIONS.md#step-51-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 51.1 | Restricted database routines and typed FastAPI endpoints for device lifecycle, single-use enrollment with mutual TLS proof, revocation, scoped cancellation and audit. Run focused isolated checks. | Implemented in bootstrap 13, migration 0017 and the isolated FastAPI services. Management approved 51.1 for isolated development. [Focused acceptance passed](tests/database/README.md#step-511-device-lifecycle-and-enrollment-smoke-check). |
| 51.2 | Consolidated HTTPS, mutual TLS and PostgreSQL acceptance for tenant isolation, authorization, concurrency, revocation, history and failure recovery. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-512-consolidated-device-management-acceptance). Management approved completion for development and isolated testing. |

Production credential infrastructure, physical hardware, live entry authorization and actuation retain separate acceptance.

## Step 52 — Biometric Consent and Face-Template Management

**Management approved the scope and design for isolated development.** Historical Step 52 covered business logic services. Bring forward consent and secure storage work from historical Steps 78 and 80 using the existing tables and backend controls. [Implementation design](docs/DECISIONS.md#step-52-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 52.1 | Restricted database routines and typed FastAPI endpoints for verified consent, encrypted synthetic templates, withdrawal and scoped cancellation. Run focused isolated checks. | Implemented with bootstrap 14, migration 0018 and isolated subject and administrator services. Management approved 52.1 for isolated development. [Focused acceptance passed](tests/database/README.md#step-521-biometric-consent-and-template-smoke-check). |
| 52.2 | Consolidated HTTPS and PostgreSQL acceptance for subject evidence, privacy, authorization, concurrency, rollback, safety and account-deletion compatibility. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-522-consolidated-biometric-consent-and-template-acceptance). Management approved completion for development and isolated testing. |

Actual capture, recognition, liveness and production key custody remain separate.

## Step 53 — Alternative Password Authentication at Terminals

**Management approved the scope and design for isolated development.** Historical Step 53 covered password hashing. Reuse the existing Argon2id implementation and bring forward the isolated terminal verification portion of historical Step 98 for FR33. [Implementation design](docs/DECISIONS.md#step-53-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 53.1 | Restricted database routines and typed backend endpoints for subject-authorized password enrollment, revocation, mutual TLS terminal verification and a private one-use proof. Run focused isolated checks. | Implemented with bootstrap 15, migration 0019 and isolated subject and terminal workers. Management approved 53.1 for isolated development. [Focused acceptance passed](tests/database/README.md#step-531-terminal-password-smoke-check). |
| 53.2 | Consolidated acceptance for subject and device binding, authorization, expiry and replay, concurrency, failures, audit and regression. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-532-consolidated-terminal-password-acceptance). Management approved completion for development and isolated testing. |

Live entry decisions, production recovery and physical terminal and gate operation retain separate acceptance.

## Step 54 — Access Eligibility and Authorization Service

**Management approved the scope and design for isolated development.** Historical Step 54 covered JWT authentication, already delivered in Step 44. Reuse current authentication, device trust and permissions to advance the isolated FR18 access decision engine from historical Step 94. [Implementation design](docs/DECISIONS.md#step-54-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 54.1 | Restricted database routines and typed terminal backend route for atomic proof consumption, live eligibility and audited decisions. Run focused isolated checks. | Implemented with bootstrap 16, migration 0020 and the isolated access decision worker. [Focused acceptance passed](tests/database/README.md#step-541-terminal-access-decision-smoke-check). |
| 54.2 | Consolidated acceptance for proof binding, grant and time boundaries, concurrent lifecycle changes, replay, failure recovery and regression. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-542-consolidated-terminal-access-decision-acceptance). Management approved completion for development and isolated testing. |

Command creation, physical actuation, biometric recognition and production readiness retain separate acceptance.

## Step 55 — Access History and Audit Retrieval APIs

Management approved the scope and design for isolated development. Historical Step 55 covered session and token management, delivered in Step 44. Advance the access history API from historical Step 67 with separate tenant-scoped access and audit reads over existing records. [Implementation design and acceptance criteria](docs/DECISIONS.md#step-55-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 55.1 | Database routines and backend implementation with focused isolated checks. | Implemented with bootstrap 17 and migration 0021. [Focused isolated checks passed](tests/database/README.md#step-551-administrator-history-smoke-check). |
| 55.2 | Consolidated acceptance testing for authorization, pagination, history preservation, redaction and query bounds. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-552-consolidated-administrator-history-acceptance). Management approved completion for development and isolated testing. |

## Step 56 — Dashboard Statistics and Access Analytics APIs

Management approved the scope and design for isolated development. Historical Step 56 covered role-based authorization, delivered in Step 45. Advance historical Step 68 with tenant-scoped access-decision aggregates for FR28 and the future FR31 dashboard. [Implementation design and acceptance criteria](docs/DECISIONS.md#step-56-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 56.1 | Database routines and backend implementation with focused isolated checks. | Implemented with bootstrap 18 and migration 0022. [Focused checks passed](tests/database/README.md#step-561-access-statistics-smoke-check). |
| 56.2 | Consolidated acceptance testing for aggregates, calendar boundaries, tenant authorization, performance and recovery. | [Passed on disposable PostgreSQL 17.12](tests/database/README.md#step-562-consolidated-access-statistics-acceptance). Management approved completion for development and isolated testing. |

## Step 57 — Isolated Face Detection and Recognition Pipeline

Management approved the scope and design for isolated development. Historical Step 57 covered organization authorization, available through the tenant-aware database and administrator session infrastructure. Advance the facial pipeline from historical Steps 71–77 and 81–84 using local synthetic fixtures. [Implementation design](docs/DECISIONS.md#step-57-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 57.1 | Model setup, face detection and alignment. | Implemented and tested on CPU with pinned local artifacts. [Focused evidence](tests/vision/README.md#focused-step-571-results). |
| 57.2 | Embedding generation and similarity matching. | Implemented and tested with synthetic SFace extraction, Step 52 envelope compatibility and tenant-scoped matching. [Focused evidence](tests/vision/README.md#focused-step-572-results). |
| 57.3 | Consolidated acceptance and performance testing. | [Passed for isolated development](tests/vision/README.md#step-573-consolidated-acceptance-and-cpu-benchmark). Management approved completion for development and isolated testing. |

## Step 58 — Camera Capture and Consent-Authorized Facial Enrollment

Management approved the scope and implementation design for isolated development. Historical Step 58 covered login rate limiting, already implemented for isolated authentication. Advance historical Steps 73 and 79 for FR03 by connecting bounded capture to the verified facial pipeline and the existing consent and template lifecycle. [Implementation design](docs/DECISIONS.md#step-58-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 58.1 | Bounded camera capture and pipeline integration. | Implemented and tested with deterministic synthetic sources. [Focused evidence](tests/vision/README.md#focused-step-581-capture-results). |
| 58.2 | Consent-authorized enrollment and encrypted persistence. | Implemented, tested and approved for isolated development. [Focused evidence](tests/database/README.md#step-582-facial-enrollment-smoke-check). |
| 58.3 | Consolidated acceptance testing. | Passed. Management approved Step 58 completion for development and isolated testing. [Consolidated evidence](tests/database/README.md#step-583-consolidated-facial-enrollment-acceptance). |

## Step 59 — Tenant-Scoped Facial Recognition

Management approved the scope for isolated development and testing. Advance FR15–FR17 by connecting bounded capture and matching to eligible encrypted templates for one verified tenant. Use synthetic inputs and disposable keys. FR18 live biometric authorization, FR19 liveness, production calibration and FR20–FR24 physical gate safety retain separate acceptance criteria. [Implementation design](docs/DECISIONS.md#step-59-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 59.1 | Eligible template retrieval and restricted decryption. Verify device-derived context, exact grants and AES-GCM binding. | Implemented, tested and approved for isolated development. [Focused checks](tests/database/README.md#step-591-recognition-reader-and-custody-smoke-check). |
| 59.2 | Recognition pipeline integration and lifecycle revalidation. Check the full candidate set under the existing tenant lock before releasing an internal outcome. | Implemented, tested and approved for isolated development. [Focused integration checks](tests/database/README.md#step-592-recognition-pipeline-smoke-check) passed. |
| 59.3 | Consolidated acceptance and performance testing. Verify concurrency, failure recovery, privacy and end-to-end latency. | Management accepted the functional evidence at `4113472`. The preinitialized capture rerun met the isolated NFR01 target at all three sizes. Management approved isolated completion at `4f08c9e`. [Acceptance](tests/database/README.md#step-593-consolidated-recognition-acceptance), [timings](tests/vision/README.md#preinitialized-capture-worker-rerun). |

## Step 60 — Isolated Liveness and Presentation-Attack Detection

Management approved the isolated scope at `3a41b3b` and the design at `4595282`. The private active RGB challenge advances FR19 and historical Steps 85 and 154 within existing capture bounds. Historical Step 60 covered the location management API, delivered in active Step 48. [Implementation design](docs/DECISIONS.md#step-60-implementation-design)

| Substep | Deliverable | Status |
|---|---|---|
| 60.1 | Implement the private, per-attempt liveness challenge and fail-closed pipeline integration. | Implemented, tested and approved for isolated development at `b595ef4`. [Focused verification](tests/database/README.md#step-601-focused-isolated-head-turn-checks). |
| 60.2 | Verify behavior and latency in isolation using synthetic cases and the Step 59 benchmark protocol. | Passed. Management approved isolated completion at `359b6b5`. [Checks](tests/database/README.md#step-602-consolidated-isolated-acceptance), [timings](tests/vision/README.md#step-602-serial-liveness-benchmark). |

## Step 61 — Isolated Biometric Access Authorization

Management approved the design at `8483d12` for isolated development. Advance FR18 with a private recognition and liveness handoff, current consent and permission checks, and a transactional access decision using the Step 54 pattern. [Implementation design](docs/DECISIONS.md#step-61-proposed-design)

| Substep | Deliverable | Status |
|---|---|---|
| 61.1 | Private handoff, single-use audit and access decision transaction. | Implemented and focused tests passed. Management approved isolated development at `b8ca70e`. [Test evidence](tests/database/README.md#step-611-focused-biometric-authorization) |
| 61.2 | Consolidated acceptance covering concurrency, deadlines, failure recovery and compatibility. | Passed on disposable PostgreSQL 17.12. Management approved isolated completion at `fae5f3a`. [Acceptance record](tests/database/README.md#step-612-consolidated-biometric-authorization) |

## Step 62 — Isolated Secure Gate Command Management

Management approved the design at `7d32d12`, conditional on documenting exact expiry limits before implementation. The isolated composition reuses the command schema and scoped cancellation routines with one controller-bound automatic `OPEN` per eligible decision. Historical Step 62 was zone management, delivered in active Step 48. Physical dispatch, obstacle safety, safe closure and independent emergency egress retain separate acceptance. [Approved design](docs/DECISIONS.md#step-62-proposed-design)

| Substep | Deliverable | Status |
|---|---|---|
| 62.1 | Private transactional command creation, cancellation and simulator acknowledgement. | Implemented and tested. Management approved isolated development at `4a50d90`. [Test evidence](tests/database/README.md#step-621-isolated-gate-command-checks) |
| 62.2 | Consolidated isolated acceptance of revalidation, concurrency, expiry, replay, rollback and compatibility. | Passed. Management approved isolated completion at `81397b9`. [Acceptance evidence](tests/database/README.md#step-622-consolidated-isolated-gate-command-acceptance) |

## Step 63 — Isolated Secure Manual Gate Override

Management approved the design at `c14aac0` for isolated development. The package advances FR23 with capability- and MFA-verified manual `OPEN`, `CLOSE` and `STOP`, operation-specific reasons, bounded command lifetime and audited simulator acknowledgement. Physical dispatch remains disabled. Historical Step 63 was the access-point management API, delivered in active Step 48. [Approved design](docs/DECISIONS.md#step-63-proposed-design)

Implementation, focused checks, consolidated acceptance, corrections and documentation formed one execution package. Management approved isolated completion at `af300c3`. [Test evidence](tests/database/README.md#step-63-isolated-manual-gate-acceptance)

## Steps 64 and 65 — Isolated gate outcomes and history

| Step | Scope | Checkpoint |
|---|---|---|
| 64 | Isolated Gate Outcome Simulation and Event Recording. Extend the existing simulator acknowledgement to synthetic outcomes, audited event persistence and safe replay handling. | Management approved isolated completion at `1bc650a`. [Test evidence](tests/database/README.md#step-64-isolated-gate-outcome-acceptance) |
| 65 | Isolated Gate Command and Event History. Use the verified Step 64 event model and Step 55 read patterns for two restricted history endpoints. | Management approved isolated completion at `c02e7a7`. [Test evidence](tests/database/README.md#step-65-isolated-gate-history-acceptance) |

Historical Steps 64 and 65 were access-plan and subscription management, delivered in active Step 49. Physical hardware dispatch and production safety acceptance remain separate.

## Steps 66–68 — Isolated administration browser package

| Step | Deliverable | Checkpoint |
|---|---|---|
| 66 | Isolated React Administration Shell and Sign-in. | Management approved isolated completion at `b17ad68`. [Evidence](tests/database/README.md#step-66-isolated-administration-browser-acceptance) |
| 67 | Isolated Administration Dashboard and History Views. | Management approved isolated completion at `b8de8c3`. [Evidence](tests/database/README.md#step-67-isolated-administration-dashboard-acceptance) |
| 68 | Isolated Manual Gate Console and End-to-End Demonstration. | Management approved isolated completion at `66dcad2`. [Evidence](tests/database/README.md#step-68-isolated-browser-gate-console-acceptance) |

Historical Steps 66–68 were permission management, access history and statistics APIs, delivered in active Steps 50, 55 and 56. The browser work reused those types of contracts and later simulator APIs with separate tested commits and evidence.

## Steps 69–71 — Administration management package

| Step | Deliverable | Approval |
|---|---|---|
| 69 | Isolated User Administration Interface. People search, profiles and lifecycle, existing role assignment and contact channels. | Management approved isolated completion at `48cc366`. [Test record](tests/database/README.md#step-69-isolated-people-browser-acceptance) |
| 70 | Isolated Facility Administration Interface. Tenant locations, zones and access points, including safe deactivation. | Management approved isolated completion at `7f427d5`. [Test record](tests/database/README.md#step-70-isolated-facilities-browser-acceptance) |
| 71 | Isolated Plans, Subscriptions and Access Permissions Interface. Entitlement workflows using the verified People and Facilities selectors. | Management approved isolated completion at `5cca9b0`. [Test record](tests/database/README.md#step-71-isolated-entitlements-browser-acceptance) |

The package advances the historical administration UI work around Steps 121–126. Historical numbering stays intact.

## Steps 72–74 — Administration, device and biometric interfaces

| Step | Isolated deliverable | Design and acceptance |
|---|---|---|
| 72 | **Role and Capability Administration Interface.** Custom role definitions, protected system roles and existing People assignment. | Management approved isolated completion at `3e4134d`. [Test record](tests/database/README.md#step-72-isolated-roles-browser-acceptance) |
| 73 | **Device Administration and Enrollment Interface.** Facility-scoped device lifecycle and one-time authorization through the existing local provisioning and mutual TLS boundary. | Management approved isolated completion at `78daeab`. [Test record](tests/database/README.md#step-73-isolated-devices-browser-acceptance) |
| 74 | **Biometric Consent and Facial Enrollment Interfaces.** Administrator metadata/removal and independently authenticated subject consent and synthetic enrollment. | Management approved isolated completion at `3e85992`. [Test record](tests/database/README.md#step-74-isolated-biometrics-browser-acceptance) |

Historical Steps 72–74 covered model provisioning, camera integration and face detection. Active Steps 57 and 58 delivered those isolated foundations. The approved interface scopes reuse them, the Step 45 role backend and the Step 51 device backend.

## Steps 75–77 — Notifications and password fallback

| Step | Proposed isolated deliverable | Design and acceptance |
|---|---|---|
| 75 | **Notification Preferences and History.** Verified destinations, subject choice per event and channel, opt-out cancellation and protected administrator history. | Isolated completion approved at `5ce7585`. [Evidence](tests/database/README.md#step-75-notification-preference-and-history-acceptance) |
| 76 | **Asynchronous Email and WhatsApp Delivery.** Queue production, local provider fixtures, receipts, retries and recovery across both channels. | Isolated completion approved at `51472cb`. [Evidence](tests/database/README.md#step-76-notification-delivery-acceptance) |
| 77 | **Alternative Password Authentication Interfaces.** Independently authorized password setup and revocation, plus the isolated terminal password path through a verified device and the existing decision-only service. | Isolated completion approved at `5d5405d`. [Evidence](tests/database/README.md#step-77-terminal-password-browser-acceptance) |

Historical Steps 75–77 covered alignment, image quality and embedding generation, delivered in active Step 57. The proposed scopes advance historical notifications Steps 103–113 and 129 and the password option in Steps 98 and 130. Step 76 builds on Step 75. Step 77 reuses existing subject and terminal boundaries independently of provider availability. Implement, verify and commit each sequentially after joint design approval. [Repository workflow](AGENTS.md#verification-and-project-tracking)

## Steps 78–80 — FYP terminal, startup and demonstration

| Step | Proposed isolated deliverable | Design and acceptance |
|---|---|---|
| 78 | **Isolated Facial Recognition Terminal.** Decision-only synthetic face authentication over verified device transport with password fallback. | Isolated completion approved at `040c682`. [Evidence](tests/database/README.md#step-78-facial-terminal-acceptance) |
| 79 | **Reproducible Local FYP Startup.** Documented PowerShell launch and teardown for the protected browser interfaces, disposable database, simulation and local notification fixtures. | Isolated completion approved at `49a0188`. [Evidence](tests/database/README.md#step-79-reproducible-local-startup-acceptance) |
| 80 | **Integrated Isolated FYP Demonstration.** Run the browser-to-simulator and history workflow from the documented startup path with synthetic identities. | Isolated completion approved at `1506dfd`. [Evidence](tests/database/README.md#step-80-integrated-isolated-demonstration) |

Historical Steps 78–80 covered biometric consent, facial registration and secure embedding storage. The isolated versions are already delivered in active Steps 52, 58 and 74. This batch advances historical terminal Step 130 and demonstration Step 179. Management approved isolated completion of Steps 78, 79 and 80 at `040c682`, `49a0188` and `1506dfd`, respectively.

## Steps 81–83 — Proposed physical camera pilot and miniature gate design

| Step | Proposed deliverable | Design and acceptance |
|---|---|---|
| 81 | **Windows Physical Camera Capture.** Verify an available webcam through supervised bounded capture before any real enrollment. | Management accepted capture, cancellation and reopening evidence at `1418215`. Preview, contention and permission checks remain pending. Device disable and restoration require local administrator access. [Evidence](docs/WindowsCameraVerification.md#attended-attempt) |
| 82 | **Consent-Controlled Real Facial Enrollment and Recognition Pilot.** Validate real capture and recognition locally using consenting volunteers, disposable custody and a separated evaluation protocol. | Management accepted preparation at `3ade84e` for planning. Authorized real-face evidence pending. [Protocol](docs/PhysicalBiometricPilot.md) |
| 83 | **Miniature Gate Architecture and Component Selection.** Review an affordable Windows-compatible tabletop design, part shortlist, power and safety boundaries, and later verification plan. | Management accepted the shortlist at `9eb2658` for planning. Procurement and bench verification pending. [Hardware package](docs/MiniatureGateArchitecture.md#purchasing-list-for-management-review) |

Historical Steps 81–83 covered similarity search, calibration and unknown-person detection. Search and unknown detection have isolated evidence from Steps 57 and 59. Step 82 advances real-world measurement and preliminary calibration without closing the production gate. Step 81 advances historical camera Step 73 from synthetic to physical capture. Step 83 advances historical component-selection Step 134. Management approved the designs at `6faca7a` subject to physical testing and participant requirements. Physical validation and final management verification retain separate checkpoints. [Repository workflow](AGENTS.md#verification-and-project-tracking)

## Steps 84–86 — Approved software controller and bench preparation

| Step | Proposed deliverable | Design and acceptance |
|---|---|---|
| 84 | **Portable Gate Controller State Machine.** Test firmware-side local safety logic using host inputs and in-memory output intents. | Management approved isolated completion at `9ecc31c`. [Evidence](firmware/README.md#step-84-verification) |
| 85 | **Authenticated Software-Controller Integration.** Exercise an isolated synthetic controller process against the existing command and audit contract. | Management approved isolated completion at `a27c2b7`. [Evidence](tests/database/README.md#step-85-software-controller-acceptance) |
| 86 | **Bench-Readiness Harness and Commissioning Packet.** Provide a reproducible software-only fault run and reviewable criteria for later physical commissioning. | Management approved isolated completion at `1a7a6c2`. [Evidence](tests/database/README.md#step-86-bench-readiness-acceptance) |

Historical Steps 84–86 covered multiple-face handling, isolated liveness and facial data lifecycle. Active Steps 57, 60 and 52 respectively established the isolated foundations, with real-world testing and release decisions still gated. The approved software scopes advance historical Steps 135–145 without a physical controller or volunteer session. Resume the pending Steps 81–83 checks as their prerequisites become available.

Management approved Steps 84–86 as complete for isolated software implementation and testing at `9ecc31c`, `a27c2b7` and `1a7a6c2`, respectively. Approved progress is 82/180. Steps 81–83 and physical commissioning remain open. [Approval record](docs/DECISIONS.md#steps-8486-final-approval-submission)

## Steps 87–89 — Proposed software-only firmware package

| Step | Proposed scope | Acceptance |
|---|---|---|
| 87 | **ESP32 Firmware Platform.** Adapt the portable core to separate WROOM and C3 build profiles. | Management approved isolated completion. Verified SDK and compilers, reproducible firmware across two Windows checkouts, and both QEMU startup and pin-map checks at `fe0bf8c`. [Evidence and build command](firmware/README.md#step-87-esp-idf-build-profiles) |
| 88 | **Sensor Monitoring and Safety Interface.** Normalize synthetic obstacle, position and cutoff feedback for the existing core. | Management approved isolated completion. Prior host matrix and both QEMU target regressions passed at `dda08c1`. Physical commissioning remains open. [Evidence](firmware/README.md#step-88-sensor-monitoring) |
| 89 | **Controller Diagnostics and Communication.** Add bounded simulated health reporting and recovery through the existing authenticated software profile. | Management approved isolated completion. Host mutual TLS, replay, revocation, simulated history, recovery and demo regression passed. Focused post-adapter integration recorded at `d692541`. [Evidence](tests/database/README.md#step-89-host-controller-diagnostics-acceptance) |

Active Steps 87–89 advance historical Steps 135–138, 140–141 and 143. Historical Steps 87–89 covered recognition accuracy, performance optimization and AI integration. Keep the existing integration and performance evidence and the separate real-world accuracy and calibration gates. Management approved the software-only designs at `869e2bb`. The historical numbering and 180-step denominator remain in force. [Designs and detailed acceptance](docs/DECISIONS.md#steps-8789-proposed-software-only-firmware-package), [historical roadmap](docs/roadmap-archive-2026-12-21.md)

## Steps 90–92 — Approved access-control acceptance package

The original Phase 6 defines these exact numbers and titles. Earlier steps delivered the underlying features in isolation. Management approved the proposed acceptance designs together at `ae4bc52`. [Original roadmap](docs/roadmap-archive-2026-12-21.md#phase-6--access-control), [designs and acceptance criteria](docs/DECISIONS.md#steps-9092-proposed-access-control-acceptance-package)

| Step | Original title | Approved evidence |
|---|---|---|
| 90 | **Identity verification** | Isolated HTTPS and database acceptance approved at `14ab7e3`. |
| 91 | **Access permission verification** | Paired decisions, protected receipts and concurrent revocation approved at `ae3080d`. |
| 92 | **Subscription validity verification** | Exact term boundaries, renewal and simulated OPEN invalidation approved at `f1d9d0f`. |

Management approved the three isolated checkpoints and the combined PostgreSQL 17.12 and simulator regressions at `8c34f07`. Steps 81–83, physical commissioning and production release gates remain open. [Evidence](tests/database/README.md#steps-9092-access-control-acceptance)

## Steps 93–95 — Approved access-control acceptance package

| Step | Original title | Approved evidence |
|---|---|---|
| 93 | **Zone and schedule verification** | Six live decisions and protected receipts, 12 exact boundary checks, overnight scheduling and both DST transitions approved at `89461fa`. |
| 94 | **Access decision engine** | Policy parity, both observed revocation waits, lifecycle checks, audit rollback and recovery approved at `f469ebf`. |
| 95 | **Access granted workflow** | Two end-to-end simulated OPEN paths, protected history, replay and expiry approved at `c9b641c`. |

Management approved the three designs at `d49bab7`. The package uses the original Phase 6 numbering and existing isolated fixtures. Execute, test, document and commit each step in order, followed by the combined regression and final management verification. [Original roadmap](docs/roadmap-archive-2026-12-21.md#phase-6--access-control), [approved designs](docs/DECISIONS.md#steps-9395-proposed-access-control-acceptance-package)

Management approved isolated completion and accepted the combined and affected regressions at `48a76c2`. [Acceptance evidence](tests/database/README.md#steps-9395-access-control-acceptance)

## Steps 96–98 — Approved access-control acceptance package

| Step | Original title | Approved evidence |
|---|---|---|
| 96 | **Access denied workflow** | Browser denials, protected history and zero unauthorized movement approved at `59a011e`. |
| 97 | **Automatic permission expiration** | Exact expiry, observed lock wait, clipped OPEN and independent grant approved at `93886ca`. |
| 98 | **Alternative authentication** | Explicit fallback, equivalent permissions, withdrawal and live proof revocation approved at `f0cedab`. |

Management approved the designs at `da0e511`. Reuse existing terminal and simulator fixtures and carry forward verified component evidence. Preserve separate tests and commits for each step, run the combined regression and submit the package for final verification. Steps 81–83, physical commissioning and production release remain pending. [Original roadmap](docs/roadmap-archive-2026-12-21.md#phase-6--access-control), [approved designs](docs/DECISIONS.md#steps-9698-proposed-access-control-acceptance-package)

Management approved isolated completion and the combined and affected regressions at `f1679e1`. [Acceptance evidence](tests/database/README.md#steps-9698-access-control-acceptance)

## Steps 99–100 — Approved manual control and access logging acceptance

| Step | Original title | Approved evidence |
|---|---|---|
| 99 | **Manual access control** | Chrome console, active STOP, operator authority, expiry and protected history approved at `e059eda`. |
| 100 | **Access attempt logging** | Paired decisions, recovery, protected history, isolation, anonymization and rollback approved at `4198fb3`. |

Management approved isolated completion of both steps and accepted the final regression at `b97acef`. The five-step packaging workflow is active. [Acceptance record](tests/database/README.md#steps-99100-manual-control-and-access-logging-acceptance)

## Steps 101–105 — Gate, access control and notification acceptance package

| Step | Original title | Acceptance status |
|---|---|---|
| 101 | **Gate simulation** | Isolated completion approved. |
| 102 | **Access control testing** | Isolated completion approved. |
| 103 | **Notification service architecture** | Isolated completion approved. |
| 104 | **Email provider integration** | Isolated completion approved. |
| 105 | **WhatsApp Business API integration** | Isolated completion approved. |

Management approved all five designs at c56f94d. Preserve ordered, separate commits and evidence for all five steps. Steps 81–83, hardware and production release remain pending. [Original roadmap](docs/roadmap-archive-2026-12-21.md#phase-6--access-control), [proposed designs](docs/DECISIONS.md#steps-101105-proposed-gate-access-control-and-notification-acceptance)

Management approved isolated completion of Steps 101–105 at `bc1a192`, `600153c`, `d3f52f7`, `5c5bb3e` and `192b599`, and accepted final regression `8b0358a`. Official progress is **101/180 (56.11%), with 79 remaining**. [Acceptance and regression evidence](tests/database/README.md#steps-101105-gate-access-control-and-notification-acceptance)

## Steps 106–110 — Notification lifecycle and content package

| Step | Original title | Acceptance status |
|---|---|---|
| 106 | **Notification consent and preferences** | Passed protected consent-to-handoff acceptance. |
| 107 | **Email only, WhatsApp only or both** | Passed complementary channel failure and two-tenant routing acceptance. |
| 108 | **Subscription expiration reminders** | Implemented and passed the configurable reminder lifecycle on migration 0032. |
| 109 | **Security alerts** | Passed classified alert mapping, privacy and pre-handoff authority checks. |
| 110 | **Notification templates** | Implemented and passed catalog v1 acceptance in two locales. |

Management approved all five designs at `f885389` for isolated execution. Each step retains a separate implementation checkpoint, commit and test record. Use synthetic data and isolated providers. Production and physical release gates remain pending. [Proposed designs](docs/DECISIONS.md#steps-106110-proposed-notification-lifecycle-and-content-package)

Management approved isolated completion of Steps 106–110 at `cf08ce3`, `80c4153`, `8491517`, `ac3cc66` and `6488075` and accepted final regression `4c1724b`. Official progress is **106/180 (58.89%), with 74 remaining**. [Test record](tests/database/README.md#steps-106110-notification-lifecycle-and-content-acceptance)

## Steps 111–115 — Approved isolated notification verification and frontend foundation

| Step | Original title | Proposed scope |
|---|---|---|
| 111 | **Background delivery and retries** | Approved for isolated use. |
| 112 | **Notification delivery history** | Approved for isolated use. |
| 113 | **Notification testing** | Approved for isolated use. |
| 114 | **UI/UX design** | Approved for isolated use. |
| 115 | **Initialize React project** | Checkpoint `95336fd`: clean lockfile installs, identical builds and one isolated four-entry HTTPS browser check passed. Approved for isolated use. |

Management approved the designs at `20350bf` for isolated execution. Each step keeps a separate checkpoint, commit and test record. Preserve production and physical release gates. [Proposed designs](docs/DECISIONS.md#steps-111115-proposed-notification-verification-and-frontend-foundation-package)

## Steps 116–120 — Frontend implementation

Management approved [these designs](docs/DECISIONS.md#steps-116120-proposed-frontend-package) at `7bb46c6`. Steps 111–115 and regression `a78d6e2` have final isolated approval. Keep the historical Step 12 record and physical blockers unchanged.

Step 116 — Frontend architecture. The shell focuses destination headings. Shared inline confirmations restore the trigger on dismissal. See docs/InterfaceDesign.md for entry ownership.

Step 117 — Connect frontend to backend. Mapped workspace operations and permissions in frontend/README.md. Kept the four HTTPS boundaries and existing mutation guards.

Step 118 — Login interface. Added a named sign-in form, linked TOTP help, accessible status and invalid organization feedback. Refresh now times out after eight seconds with generic feedback.

Step 119 — Administrator dashboard. Grouped the administration navigation, added a collapsible mobile menu and independently gated Administrative audit through the existing history API. Kept server checks authoritative.

Step 120 — Receptionist dashboard. Initial finding at `f0ff47f`, superseded for isolated testing by the separate correction below. Verified the Receptionist/Operator boundary. Only view_access_logs is seeded, while migrations 0011–0012 and 0021 require live Administrator identity for reports. No operations are reachable under this role. Dashboard implementation and positive flows remain pending a management decision on operator authentication and read scope. No privilege changes.

Management approved isolated completion of Steps 116 `dbd7490`, 117 `8e2df90`, 118 `8f39c49` and 119 `f5495b1` and regression `6934d96`. Step 120 `f0ff47f` has boundary acceptance only and remains uncounted.

## Step 120 correction — Receptionist dashboard

Management approved the isolated [contract](docs/DECISIONS.md#step-120-correction--receptionist-dashboard). The [verified matrix](frontend/README.md#step-120-receptionist-boundary) limits this separate MFA session to a restricted tenant decision list under the existing grant. The isolated checks at `3e0b6cd` cover valid reads, expiry, revocation, cross-purpose denial and privacy. Real operator onboarding and recovery require separate approval.

## Steps 121–125 — Approved isolated interface verification package

Original titles preserved. [Designs and acceptance criteria](docs/DECISIONS.md#steps-121125--proposed-interface-verification-package) received joint approval at `8be0749`. The package proceeds independently of Step 120.

| Step | Original title | Review focus and prior evidence |
|---|---|---|
| 121 | Organization and location management | Tenant context, restricted provisioning and authorized location lifecycle (41, 48, 70). Track the organization lifecycle gap separately. |
| 122 | User management interface | People search, profile, contact privacy, role boundaries and account lifecycle (46–47, 69, 72). |
| 123 | Facial registration interface | Independent consent, synthetic capture, safe feedback, template removal and password fallback (52, 58, 74). |
| 124 | Zone and access point management | Parent selection, inherited inactivity, devices, scoped cancellation and preserved safety history (48, 70, 73). |
| 125 | Subscription management | Plan dependencies, assignment, renewal, stored and derived status, suspension and revocation (49, 71, 92). |

The five isolated checkpoints are `9ee73e7` (121), `2058d39` (122), `9d8a552` (123), `f7757c5` (124) and `b199847` (125). See the [focused evidence and shared regression](tests/database/README.md#steps-120125--combined-browser-regression). Final approval remains separate from design approval.

Step 120 — Receptionist dashboard. Implemented the separate isolated /operator flow with password and TOTP workers, distinct five-minute session and JWT, no refresh, live revalidation and four-field decision history. Only the disposable synthetic composition enables it. All six designs received management authorization at 8be0749. Production provisioning and recovery remain open. Final verification pending.

Step 121 — Organization and location management. Verified current organization context and location changes. Organization-wide configuration and lifecycle writes still lack approved API and grant coverage, so FR05 remains partially open. Final verification pending.

Step 122 — User management interface. Verified People through existing user and role APIs without widening permissions. Final verification pending.

Step 123 — Facial registration interface. Added accessible processing feedback after subject confirmation and an abort check before submission. Kept synthetic capture separate from administrator metadata and removal. Final verification pending.

Step 124 — Zone and access point management. Changing the parent filter clears the previously selected facility and its detail request. No changes to device or gate authorization. Final verification pending.

Step 125 — Subscription management. The subscription view now suppresses plan filtering and assignment when the plan selector is unauthorized. Existing terms and independently authorized operations remain available. Final verification pending.

## Production release gates

- Administrative MFA enrollment, verification and recovery are implemented and tested. Privileged sessions require verified MFA.
- Tenant isolation, role delegation limits and device authentication pass negative and concurrent tests.
- Biometric withdrawal prevents subsequent face-based authorization, and persistence and cache deletion are verified.
- The two-second recognition target is evaluated with representative tenant sizes. Recognition and liveness thresholds are validated.
- Unverifiable entry is denied. Emergency egress and obstacle protection are independently tested with database and network failure.
- Notification consent, routing, cancellation and webhook verification are tested.
- Retention periods, consent policy, key management and recovery procedures are approved. All open production-blocking decisions in [DECISIONS.md](docs/DECISIONS.md) are resolved.

## Roadmap revision history

| Date | Revision | Effect |
|---|---|---|
| 2026-12-21 | Recorded project-manager-verified checkpoint following Step 41 and reconciled the database/security phase with tested migration 0007. | Existing phase numbering and 180-step denominator preserved. Overall completion 40/180; Step 42 next. No additional numbered completion inferred. |
| 2026-12-21 | Completed and tested the requested Step 42 initial administrator password enrollment migration. | 41/180 completed; next sequential checkpoint Step 43. Original Step 43 wording remains unavailable. Phase numbering and denominator preserved. |
| 2026-12-21 | Documented proposed O02/O10/O11 authentication and activation design for management review. | Step 43 implementation pending approval; no additional numbered completion. 41/180 and existing phase/step numbering preserved. |
| 2026-12-21 | Completed independent security review against `01614de`; reran existing migrations through 0008 on disposable PostgreSQL and recorded required corrections and recommended simplifications. | Step 43 remains pending management decision on corrected activation-first scope, credential binding and flow-state architecture. 41/180 completed; no new numbered completion or approved change. |
| 2026-12-21 | Management approved reduced activation-first direction D15; finalized schema, privilege, operational and acceptance contracts addressing high findings. | Detailed specification awaits sign-off before 0009. Independent review/architecture decision work adds no completed numbered step. 41/180 completed; Step 43 pending, existing phase/step numbering retained. |
| 2026-12-22 | Conditional development approval and implementation of initial administrator activation. Disposable PostgreSQL tests verified the migration and activation core using genuine Argon2id and encrypted TOTP. | Step 43 remains pending the outstanding application and database acceptance. Numbering and denominator preserved at 41/180. |
| 2026-12-22 | Proposed three Step 43.7 substeps for management approval after reviewing V01–V08 and the evidence at `cf875b1`. | All V criteria and the 180-step denominator preserved. No implementation or new acceptance result. Step 43 remains open at 41/180. |
| 2026-12-22 | Management approved the three-package Step 43.7 structure for isolated testing. Verified 43.7a with local providers and disposable PostgreSQL. | External provider assurance stays open. 43.7b is the next delivery package. Step 43 remains pending, 41/180. |
| 2026-12-22 | Delivered and verified isolated 43.7b on disposable PostgreSQL 17.12 with separate local workloads, shared admission, scoped custody and clock/restart checks. | 43.7c is next. Unresolved external assurance and production settings remain open. Step 43 remains pending, 41/180. |
| 2026-12-22 | Delivered 43.7c and consolidated A01–A13 and V01–V08 evidence for management. | Isolated development approval recommended. Step 43 remains pending at 41/180. External provider and production gates preserved. |
| 2026-12-22 | Management approved Step 43 completion for development and isolated testing only at the verified `4575fce` checkpoint. Proposed Step 44 for scope review. | 42/180 completed. Original numbering and production gates preserved. |
| 2026-12-22 | Recorded management approval of Step 44 scope and drafted the implementation design. | Design review pending. No implementation or new numbered completion. 42/180 remains the verified total. |
| 2026-12-22 | Management approved isolated Step 44 development. Implemented and smoke-tested 44.1 on disposable PostgreSQL 17.12. | Step 44.2 is next. Step 44 remains open and completion remains 42/180. |
| 2026-12-22 | Completed the single 44.2 isolated acceptance package, corrected the credential lock-wait expiry defect in 0011 and verified malformed-cookie handling. | All consolidated isolated groups passed. Step 44 is pending management approval, 42/180 confirmed. |
| 2026-12-22 | Management approved Step 44 development completion at verified checkpoint `b3e9ebb`; proposed Step 45 scope. | 43/180 completed. Production gates and original numbering preserved. |
| 2026-12-22 | Management approved Step 45 scope; documented the conservative delegation design and 45.1/45.2 delivery plan at d2ad6c0. | Implementation and testing pending. Step 44 remains the latest completion, 43/180. Original numbering and production gates preserved. |
| 2026-12-22 | Management approved the isolated Step 45 design. Delivered 45.1 using 0012 and a dedicated role administration worker. Focused PostgreSQL/HTTPS checks passed. | Step 45.2 consolidated acceptance pending. 43/180 confirmed. |
| 2026-12-22 | Completed consolidated 45.2 isolated acceptance through 0012 on disposable PostgreSQL 17.12. Reused valid evidence and verified remaining time, permission, real race, revocation, rollback and audit controls. | All isolated acceptance groups passed. Step 45 pending management approval, 43/180 confirmed. |
| 2026-12-22 | Management approved Step 45 completion at verified checkpoint 4595f8c for development and isolated testing. Proposed Step 46 user-management database scope. | 44/180 completed. Original numbering and production gates preserved. |
| 2026-12-22 | Management approved Step 46 scope; documented the database-first design and 46.1/46.2 delivery plan at 3f1db52. | Implementation and consolidated testing pending. Step 45 remains the latest completion, 44/180. Original numbering and production gates preserved. |
| 2026-12-22 | Management approved the isolated Step 46 design. Delivered 46.1 database routines in 0013 and passed focused PostgreSQL checks. | Step 46.2 consolidated database acceptance pending. 44/180 confirmed. Backend integration and production gates remain pending. |
| 2026-12-22 | Step 46.2 consolidated database acceptance passed against migration 0013. | Step 46 submitted for management completion approval. Overall progress remains 44/180. |
| 2026-12-22 | Management approved Step 46 and closed the planned database foundation phase for isolated development. | 45/180 completed. Functional backend development is current. Step 47 is proposed and production gates remain open. |
| 2026-12-22 | Management approved Step 47 scope. Recorded the implementation design and the 47.1/47.2 delivery plan. | 45/180 completed. Implementation and acceptance remain pending. |
| 2026-12-22 | Recovered and archived the original 180 numbered titles from the 2026-12-21 project roadmap, as authorized by the project owner. | Historical reference only. Active numbering, scopes, verification, completion count and production gates unchanged. |
| 2026-12-22 | Management approved the isolated design. Step 47.1 delivered the authenticated user API and passed focused HTTPS and disposable database checks. | Step 47.2 consolidated acceptance pending. 45/180 completed. |
| 2026-12-22 | Step 47.2 isolated HTTPS and PostgreSQL acceptance passed. | Step 47 submitted for management approval. 45/180 completed. Production release gates remain open. |
| 2026-12-22 | Management approved Step 47 completion for development and isolated testing. Reviewed the recovered historical roadmap and proposed active Step 48 for tenant facilities management. | 46/180 completed. Step 48 scope and production gates remain pending. |
| 2026-12-22 | Management approved Step 48 scope. Documented the facilities API, authorization and deactivation design and the 48.1/48.2 delivery plan. | 46/180 completed. Implementation and consolidated acceptance remain pending. |
| 2026-12-22 | Management approved the design for isolated development. Delivered Step 48.1 and passed focused HTTPS checks on disposable PostgreSQL. | 48.2 consolidated acceptance pending. 46/180 completed. |
| 2026-12-22 | Management approved 48.1 for isolated development. Consolidated 48.2 passed through protected HTTPS and disposable PostgreSQL. | Step 48 submitted for management completion approval. 46/180 completed. Production and hardware gates remain open. |
| 2026-12-23 | Management approved Step 48 completion for development and isolated testing. Proposed Step 49 access-plan and subscription APIs using the recovered roadmap and existing schema. | 47/180 completed. Step 49 scope and production gates remain pending. |
| 2026-12-23 | Management approved Step 49 scope. Documented API, renewal, validity, retirement and authorization contracts and the 49.1/49.2 delivery plan. | 47/180 completed. Implementation and consolidated acceptance remain pending. |
| 2026-12-23 | Management approved the design for isolated development. Delivered 49.1 and passed focused HTTPS and PostgreSQL checks. | 49.2 consolidated acceptance pending. 47/180 completed. |
| 2026-12-23 | Management approved 49.1 for isolated development. Consolidated 49.2 passed over protected HTTPS and disposable PostgreSQL. | Step 49 submitted for management completion approval. 47/180 completed. Production release requirements remain open. |
| 2026-12-23 | Management approved Step 49 completion for development and isolated testing. Proposed Step 50 permission and schedule management after reviewing the historical roadmap and current schema. | 48/180 completed. Step 50 scope and production release gates remain pending. |
| 2026-12-23 | Management approved Step 50 scope. Documented grant operations, validity, dependencies, audit and cancellation, with two delivery substeps. | 48/180 completed. Implementation and acceptance remain pending. |
| 2026-12-23 | Management approved the design for isolated development. Delivered Step 50.1 and passed focused HTTPS and PostgreSQL checks. | Step 50.2 consolidated acceptance pending. 48/180 completed. |
| 2026-12-23 | Management approved 50.1 for isolated development. Consolidated 50.2 passed over protected HTTPS and disposable PostgreSQL. | Step 50 submitted for management completion approval. 48/180 completed. Production release gates remain open. |
| 2026-12-23 | Recorded management approval of Step 50 based on the existing consolidated acceptance at 1a3b6e8. Reviewed the historical roadmap and approved device architecture and proposed Step 51. | 49/180 completed. Scope approval and production release gates remain pending. |
| 2026-12-23 | Management approved Step 51 scope. Defined the device lifecycle, isolated mutual TLS enrollment, restricted permissions and 51.1/51.2 delivery. | Design approval, implementation and testing pending. 49/180 completed. |
| 2026-12-23 | Management approved Step 51 design for isolated development. Implemented the device lifecycle and mTLS enrollment in 51.1. | Step 51.2 pending. 49/180 completed. |
| 2026-12-23 | Management approved 51.1 for isolated development. Consolidated 51.2 passed over protected HTTPS, mutual TLS and disposable PostgreSQL. | Step 51 submitted for management completion approval. 49/180 completed. Production release gates remain open. |
| 2026-12-23 | Management approved Step 51 completion for development and isolated testing. Reviewed the historical roadmap and biometric architecture and proposed Step 52. | 50/180 completed. Step 52 scope and production gates remain pending. |
| 2026-12-23 | Management approved Step 52 scope. Documented the consent evidence, encrypted template lifecycle, isolation and 52.1/52.2 delivery. | Design approval, implementation and testing pending. 50/180 completed. |
| 2026-12-23 | Management approved Step 52 design for isolated development. Implemented biometric consent and synthetic template management in 52.1. | Step 52.2 pending. 50/180 completed. |
| 2026-12-23 | Management approved 52.1 for isolated development. Consolidated 52.2 passed using synthetic identities and fixtures over protected HTTPS and disposable PostgreSQL. | Step 52 submitted for management completion approval. 50/180 completed. Production release gates remain open. |
| 2026-12-23 | Management approved Step 52 completion for development and isolated testing. Reviewed the historical roadmap and proposed Step 53 terminal password authentication. | 51/180 completed. Step 53 scope and production gates remain pending. |
| 2026-12-23 | Management approved Step 53 scope. Documented independent credential setup, terminal proof boundaries and 53.1/53.2 delivery. | Design approval, implementation and testing pending. 51/180 completed. |
| 2026-12-23 | Management approved the Step 53 design for isolated development. Implemented subject-authorized password setup, terminal mutual TLS verification and private proof consumption in 53.1. | Step 53.2 pending. 51/180 completed. |
| 2026-12-23 | Management approved 53.1 for isolated development. Consolidated 53.2 passed using protected HTTPS, mutual TLS and disposable PostgreSQL. | Step 53 submitted for management completion approval. 51/180 completed. Production release gates remain open. |
| 2026-12-23 | Management approved Step 53 completion for development and isolated testing. Reviewed the historical roadmap and current architecture and proposed Step 54. | 52/180 completed. Step 54 scope and production release gates remain pending. |
| 2026-12-23 | Management approved Step 54 scope. Documented the terminal decision transaction, bounded results, revalidation and 54.1/54.2 delivery. | Design approval, implementation and testing pending. 52/180 completed. |
| 2026-12-23 | Management approved the Step 54 design for isolated development. Implemented the atomic proof and eligibility decision in 54.1. | Step 54.2 pending. 52/180 completed. |
| 2026-12-24 | Management approved 54.1 for isolated development. The consolidated 54.2 acceptance package passed. | Step 54 completion approval pending. 52/180 completed. |
| 2026-12-24 | Management approved Step 54 completion for development and isolated testing. Proposed Step 55 after reviewing historical Steps 55 and 67. | 53/180 completed. Step 55 scope approval pending. |
| 2026-12-24 | Management approved Step 55 scope. Documented the read API design and acceptance plan for 55.1 and 55.2. | Design approval pending. 53/180 completed. |
| 2026-12-24 | Management approved the Step 55 design for isolated development. Implemented the two administrator history routes and restricted reads in 55.1. | Focused isolated checks passed. Step 55.2 pending. 53/180 completed. |
| 2026-12-24 | Management approved 55.1 for isolated development. The consolidated 55.2 package passed. | Step 55 completion approval pending. 53/180 completed. |
| 2026-12-24 | Management approved Step 55 completion for development and isolated testing. Proposed Step 56 using historical Steps 56 and 68. | 54/180 completed. Step 56 scope approval pending. |
| 2026-12-24 | Management approved Step 56 scope. Documented the aggregate API contract and acceptance plan for 56.1 and 56.2. | Design approval pending. 54/180 completed. |
| 2026-12-24 | Management approved the Step 56 design for isolated development. Implemented the statistics route and restricted aggregate routine in 56.1. | Focused isolated checks passed. Step 56.2 pending. 54/180 completed. |
| 2026-12-24 | Management approved 56.1 for isolated development. The consolidated 56.2 package passed. | Step 56 completion approval pending. 54/180 completed. |
| 2026-12-24 | Management approved Step 56 completion for development and isolated testing. Proposed Step 57 after reviewing the remaining facial recognition requirements and the historical roadmap. | 55/180 completed. Step 57 scope approval pending. |
| 2026-12-24 | Management approved Step 57 scope. Documented the isolated vision design and the delivery plan for 57.1–57.3. | Design approval pending. 55/180 completed. |
| 2026-12-24 | Management approved the Step 57 design. Provisioned the verified local models and implemented bounded CPU face detection and alignment in 57.1. | Six focused synthetic checks passed. Step 57.2 next. 55/180 completed. |
| 2026-12-24 | Management approved 57.1 for isolated development. Implemented normalized SFace embedding extraction and bounded tenant-scoped matching in 57.2. | Fourteen focused vision checks passed. Step 57.3 pending. 55/180 completed. |
| 2026-12-24 | Management approved 57.2 for isolated development. The consolidated synthetic acceptance and CPU benchmark passed. | Step 57 completion approval pending. 55/180 completed. |
| 2026-12-24 | Management approved Step 57 completion for development and isolated testing. Proposed Step 58 after reviewing camera integration and facial registration requirements. | 56/180 completed. Step 58 scope approval pending. |
| 2026-12-24 | Management approved Step 58 scope. Documented bounded capture, subject-authorized persistence and the delivery plan for 58.1–58.3. | Design approval pending. 56/180 completed. |
| 2026-12-24 | Management approved the Step 58 design. Implemented and tested supervised local capture and the private embedding handoff in 58.1. | Step 58.2 next. 56/180 completed. |
| 2026-12-24 | Management approved 58.1 for isolated development. Implemented protected synthetic subject enrollment and encrypted template persistence in 58.2. | Focused isolated checks passed. Step 58.3 next. 56/180 completed. |
| 2026-12-24 | Management approved 58.2 for isolated development. Consolidated 58.3 verified expiry, transactional lifecycle races, recovery, privacy and password fallback. | Step 58 submitted for isolated completion approval. 56/180 completed. |
| 2026-12-24 | Management approved Step 58 completion for development and isolated testing. Proposed Step 59 to integrate historical similarity search and unknown-person detection with eligible encrypted templates. | 57/180 completed. Step 59 scope approval pending. |
| 2026-12-24 | Management approved the isolated Step 59 scope. Defined 59.1 retrieval and custody, 59.2 integration and live revalidation, and 59.3 consolidated acceptance and timing. | Design review and implementation pending. 57/180 completed. |
| 2026-12-24 | Management approved the Step 59 design at `5822d3b`. Implemented and tested the private read and custody boundaries in 59.1. | Step 59.2 next. 57/180 completed. |
| 2026-12-24 | Management approved 59.1 at `6b30664`. Implemented 59.2 and verified private capture, real-model matching, shared deadline and lifecycle revalidation. | Step 59.3 next. 57/180 completed. |
| 2026-12-24 | Management approved 59.2 at `0e68311`. Ran 59.3 functional acceptance and measured full recognition latency. | Functional acceptance passed. NFR01 shortfall submitted for review. 57/180 completed. |
| 2026-12-24 | Management accepted functional evidence at `4113472` and kept Step 59 open for NFR01. Preinitialized isolated capture and repeated the full serial benchmark. | All three groups met the isolated NFR01 target. Management completion approval pending. 57/180 completed. |
| 2026-12-24 | Management approved isolated Step 59 completion at `4f08c9e`. Proposed isolated liveness and presentation-attack detection for Step 60. | 58/180 completed. Step 60 scope pending. |
| 2026-12-24 | Management approved isolated Step 60 scope at `3a41b3b`. Documented the active RGB design and the 60.1 implementation and 60.2 verification packages. | Design approval pending. 58/180 completed. |
| 2026-12-25 | Management approved the design at `4595282`. Implemented the private randomized head-turn challenge and recognition gate in 60.1. | Step 60.2 next. 58/180 completed. |
| 2026-12-25 | Management approved 60.1 at `b595ef4`. Ran the consolidated isolated checks and measured recognition with liveness against the Step 59 baseline. | Step 60 completion awaits management approval. 58/180 completed. |
| 2026-12-25 | Management approved Step 60 at `359b6b5` for isolated development and testing. Proposed Step 61 private biometric access authorization. | 59/180 completed. Step 61 design approval pending. |
| 2026-12-25 | Management approved the Step 61 design at `8483d12`. Implemented 61.1. Focused PostgreSQL, vision and password authorization checks passed. | Step 61.2 next. 59/180 completed. |
| 2026-12-25 | Management approved 61.1 at `b8ca70e`. The serial 61.2 suite passed, including ten observed lifecycle orderings, one winning concurrent replay, expiry during lock waits and fail-closed recovery. | Step 61 submitted for isolated completion approval. 59/180 completed. |
| 2026-12-25 | Management approved Step 61 isolated completion at `fae5f3a`. Reviewed existing gate command infrastructure and proposed Step 62. | 60/180 completed. Step 62 design approval pending. |
| 2026-12-25 | Management approved the Step 62 design at `7d32d12` conditional on exact expiry limits. Documented the limits and passed focused 62.1 checks on disposable PostgreSQL 17.12. | 62.2 next. 60/180 completed. |
| 2026-12-25 | Management approved 62.1 at `4a50d90`. Consolidated isolated acceptance passed. Management established one execution package per future main step after design approval, with existing numbered checkpoints and final verification retained. | Step 62 submitted for final management approval. 60/180 completed. |
| 2026-12-25 | Management approved Step 62 isolated completion at `81397b9`. Reviewed the existing operator, controller and command boundaries and proposed Step 63 for FR23. | 61/180 completed. Step 63 design approval pending. |
| 2026-12-25 | Management approved the Step 63 design at `c14aac0`. Implemented and tested the isolated manual override as one execution package. | 61/180 completed. Final Step 63 management verification pending. |
| 2026-12-25 | Management approved Step 63 isolated completion at `af300c3`. Proposed Step 64 gate simulation and event recording, followed by Step 65 gate history. Recorded the approved optional two-step workflow. | 62/180 completed. Both designs await management approval. |
| 2026-12-25 | Management approved both isolated designs at `406db2d`. Step 64 was implemented, verified and committed at `1bc650a` before Step 65. The Step 65 isolated history suite then passed. | Both steps submitted for final management approval. 62/180 confirmed. |
| 2026-12-25 | Management approved isolated completion of Steps 64 and 65 at `1bc650a` and `c02e7a7`. Proposed Steps 66–68 and established the compatible three-step workflow. | 64/180 completed. Three designs await joint approval. |
| 2026-12-25 | Management approved the three isolated designs at `f42c266`. Verified Step 66 at `b17ad68` and Step 67 at `b8de8c3` before adding and testing the Step 68 simulator console. | Three separate checkpoints submitted for final management approval. 64/180 confirmed. |
| 2026-12-25 | Management approved isolated completion of Steps 66–68 at `b17ad68`, `b8de8c3` and `66dcad2`. Proposed the next management interface package. | 67/180 completed. Step 69–71 designs await joint approval. |
| 2026-12-25 | Management approved the three isolated designs at `0cf868d`. Implemented and tested People at `48cc366` and Facilities at `7f427d5` before Entitlements. The final browser bundle passed Steps 66–71 acceptance and regressions. | Three tested checkpoints submitted for joint final management verification. 67/180 confirmed. |
| 2026-12-25 | Management approved isolated completion of Steps 69–71 at `48cc366`, `7f427d5` and `5cca9b0`. Proposed Steps 72–74 for role, device and biometric interfaces. | 70/180 confirmed. Joint design approval pending. |
| 2026-12-25 | Management approved the isolated Steps 72–74 designs at `9d84fb3`. Roles passed at `3e4134d` and Devices passed at `78daeab` before Biometrics. The final bundle passed Steps 66–74 Chrome acceptance and regressions. | Three tested checkpoints submitted for joint management verification. 70/180 confirmed. |
| 2026-12-25 | Management approved isolated completion of Steps 72–74 at `3e4134d`, `78daeab` and `3e85992`. Proposed Steps 75–77 for notification management, channel delivery and password fallback. | 73/180 confirmed. Joint design approval pending. |
| 2026-12-25 | Management approved Steps 75–77 at `4c98df7`. Step 75 passed isolated browser and database acceptance. | Step 76 next. Joint final management verification remains pending. 73/180 confirmed. |
| 2026-12-25 | Step 76 added and verified committed-source notification generation and local asynchronous delivery after Step 75 commit `5ce7585`. | Step 77 next. Joint final verification pending. 73/180 confirmed. |
| 2026-12-25 | After Step 76 checkpoint `51472cb`, Step 77 passed isolated Chrome acceptance for subject password management and decision-only terminal access over mutual TLS. | Steps 75–77 submitted for joint final verification. 73/180 confirmed. |

Management subsequently approved isolated completion of Steps 75–77 at `5ce7585`, `51472cb` and `5d5405d`. Proposed active Steps 78–80 for the facial terminal, local startup and integrated demonstration. 76/180 confirmed. Joint design approval is pending.

Management approved all three designs at `18431d1`. Step 78 passed at `040c682` and Step 79 passed at `49a0188`. Step 80 verified the integrated walkthrough and the package is submitted for joint final verification. The approved count remains 76/180.

Management approved isolated completion of Steps 78–80 at `040c682`, `49a0188` and `1506dfd`. Proposed Steps 81–83 for physical camera capture, a consent-controlled recognition pilot and miniature gate component selection. 79/180 confirmed. Joint design approval is pending.

Management approved the conditional designs at `6faca7a`. Step 81 camera preparation is recorded at `c8ae5a4` and Step 82 pilot preparation at `8d34c7a`. Step 83 completed the tabletop architecture, cost and fault review for submission. Attended Step 81 camera verification and Step 82 participant approvals and measurements remain pending. The approved count remains 79/180.

Management accepted Step 82 preparation at `3ade84e` and Step 83's purchasing shortlist at `9eb2658` for planning. Proposed Steps 84–86 for a portable controller core, authenticated software integration and bench-readiness verification. Steps 81–83 remain pending and the approved count stays at 79/180. Joint design approval is pending.

## Steps 126–130 — Isolated verification awaiting management acceptance

Management approved isolated completion of 120, 122, 123, 124 and 125 and the combined regression at `ae45fac`. Step 121 remains partial. Its [separate FR05 correction](docs/DECISIONS.md#step-121-correction--organization-and-location-management) proposes tenant profile editing and independently controlled platform lifecycle actions. Lifecycle privileges remain disabled.

| Step | Original title | Remaining interface checks |
|---|---|---|
| 126 | Permission management | Grant lifecycle, schedules, expiry and separately authorized selectors |
| 127 | Access history interface | Ordered paging, filters, anonymization and operator versus administrator visibility |
| 128 | Statistics dashboard | Accessible daily chart, reporting zones and reconciliation with existing totals |
| 129 | Notification preferences | Verified destinations, four channel combinations, consent changes and opt-out |
| 130 | Live access terminal | Synthetic liveness, explicit password fallback, timeouts and simulated outcomes |

[Acceptance criteria](docs/DECISIONS.md#steps-126130--proposed-interface-package) received joint design approval at `8830430`. Keep independent checkpoints, evidence, commits and pushes. Physical dependencies at 81–83 remain open.

### Step 121 — Organization profile and platform preflight

Management approved the separate 121 correction and joint 126–130 designs at 8830430. Added the tenant profile editor with live Administrator binding, five-minute MFA, immutable slug, expected revision, request deduplication and protected receipts. Private isolated signature preflight checks independent operator and reviewer identity. Partial only. The provider can resume after prepare_notification commits and send outside the tenant lock in backend/notification_delivery.py::_handoff. Under the approved fencing condition, keep platform writes disabled pending separate review of a drain barrier for in-flight sends and durable invalidation across proof issuers. Proposed review scope includes a suspension epoch checked by every proof consumer, quiescing handoffs before suspension commits and preserving ambiguous outcomes. No platform execution role, single-use consumption, suspension, restoration, deletion or associated revocation, safety and race evidence claimed.

### Step 126 — Permission management

Gated permission and subscription selectors independently. Without location authority keep permission history but suppress grant creation. Without plan authority keep direct grants. No backend privilege changes. Final management verification pending.

### Step 127 — Access history interface

Bound administrative access cursors to the authenticated tenant, session, actor, normalized filters and position with a per-application HMAC. The existing UI passes the complete cursor back. Restart requires a fresh first page. Operator projection and audit cursor remain separate. Final management verification pending.

### Step 128 — Statistics dashboard

Added a responsive daily bar chart with explicit date, total, granted and denied labels above the retained table. Uses the existing protected Overview response and a common scale. Final management verification pending.

### Step 129 — Notification preferences

Verified independent subject preference changes and channel-specific contact replacement with the existing APIs. No delivery or privilege changes. Final management verification pending.

### Step 130 — Live access terminal

Extended synthetic terminal acceptance through existing verified devices and updated the isolated simulator launcher to migration 0034 for profile compatibility. Physical pilot settings unchanged. Final management verification pending.

## Steps 131–135 — Design approved at 8045eaf

Management approved Steps 126–130 and regression `94754a1` for isolated development and testing. This supersedes their pending reviews above. Step 121 profile and preflight `ea935e4` remain partial. Management also approved isolated work on the [separate drain protocol](docs/DECISIONS.md#step-121-separate-lifecycle-correction--proposed-drain-protocol). All activation gates remain in force.

| Step | Archived title | Distinct deliverable |
|---|---|---|
| 131 | Manual gate control interface | Simulator authority, uncertainty and reconciliation checks |
| 132 | Responsive design | Four entries plus operator view, reflow and accessibility |
| 133 | Frontend testing | Coverage matrix and remaining high-risk browser checks |
| 134 | Select hardware components | Step 83 component, wiring and purchasing review sheet |
| 135 | ESP32 development environment | Reproducible fresh Windows shell and dual-target verification |

See [designs and measurable acceptance](docs/DECISIONS.md#steps-131135--proposed-verification-and-prototype-preparation). Preserve independent checkpoints, tests, documentation, commits and pushes after joint approval. Steps 81–83 remain open. Neither equipment purchases nor physical testing are authorized.

### Step 121 — Disposable lifecycle barrier, partial

Management approved the separate correction and Steps 131–135 designs at `8045eaf`. The disposable PostgreSQL composition now exercises monotonic tenant revisions, dual signed approvals, durable single-use admission, an isolated recording child, termination evidence, quarantine and signed reconciliation. Defer drain if STOP is pending because the Step 63 session trigger cancels pending manual commands. No migration, service grant or application lifecycle writer enabled.

**Partial, release blocked.** Only the test sink has exclusive sender access. Existing notification transports and challenge delivery can still bypass it. The private schema uses the disposable observer with no service grants. Before rollout replace fixture eligibility flags with live job checks, prove exclusive transport isolation including old workers, migrate every session, proof, challenge and start consumer to the same revision and test stale lock waiters. Require real supervisor loss and process-tree proof, restricted RLS identities, quiescent backfill and full concurrent lifecycle acceptance before enabling writes. No implicit recovery of lost process handles.

### Step 131 — Manual gate control interface

Simulation only. Unknown results now require another confirmation with a warning and original intent. Cancel restores keyboard focus. Ignore superseded history responses. The existing flag and three-grant check remain mandatory. Reuse Step 99 STOP and acknowledgement, Step 101 safety and Step 120 operator denial. Pending management review.

### Step 132 — Responsive design

Hardened narrow grid and header wrapping, control borders and field sizing. Added the Organization profile stop to the keyboard path. Preserve inline confirmation and labeled scrollable tables. Screen-reader interaction, physical devices and browser toolbar zoom remain manual. Operator, chart and enrolled subject width checks join the final shared regression.

### Step 133 — Frontend testing

See the [browser matrix](docs/FrontendEvidence.md) for all workspaces, actors, fixtures and remaining manual checks. The focused profile extends the sign-out race with two-tab redaction checks and denies direct manual commands when simulation is disabled. Step 121 remains partial. Pending verification.

### Step 134 — Select hardware components

Step 134 review sheet in docs/GatePurchaseReview.md reconciles the Step 83 options, wiring, budgets and release gates. WROOM remains preferred. C3 requires qualification. No procurement clearance, physical tests or output activation.

### Step 135 — ESP32 development environment

The fresh-shell wrapper verifies the pinned installation, compares firmware inputs with 7cfa71f and builds a clean sparse snapshot outside Git. This keeps unrelated Git version strings out of the image comparison. See firmware/README.md for the command and reference hashes. Both targets passed isolated verification. Submit 131 cc0c09c, 132 7ed513a, 133 8923edc, 134 c4ff718 and 135 together. The separate 121 checkpoint 3ce3a1e remains partial. No step counted or physical release authorized.

## 2026-12-28 — Isolated approvals and proposed Steps 136–140

Management approved Steps 131 `cc0c09c`, 132 `7ed513a`, 133 `8923edc` and 135 `ef5786c` for isolated development and testing. These approvals supersede the pending reviews above. Four additions give **129/180 (71.67%), 51 remaining**. No renumbering or change to the denominator.

- **Step 121** `3ce3a1e` remains partial. Keep lifecycle writes disabled. Complete [exclusive delivery, restricted identities and end-to-end revision enforcement](docs/DECISIONS.md#step-121--lifecycle-release-conditions) separately. Retain the disposable barrier evidence.
- **Step 134** `c4ff718` remains partial. Resolve [component qualifications](docs/DECISIONS.md#step-134--qualification-hold) and delivered pricing before requesting purchase clearance. Steps 81–83 remain open.

### Steps 136–140 approved for isolated software work at d664687

The [original roadmap](docs/roadmap-archive-2026-12-21.md) and [acceptance contracts](docs/DECISIONS.md#steps-136140--proposed-software-verification-and-hardware-boundaries) govern the next five checkpoints. Scope approval permits software-only implementation and verification. Final approval is separate.

| Step | Original title | Isolated software scope | Pending physical verification |
|---|---|---|---|
| 136 | ESP32 firmware | Inject stalled safety cycles and test inhibited recovery using Steps 84, 87–88 and 135 | Independent watchdog, boot pins, reset and brownout |
| 137 | Secure device authentication | Verify controller boot and reconnect against Steps 51, 73 and 85 | Board credential custody, provisioning and clock |
| 138 | Backend–ESP32 communication | Exercise authenticated loopback, deadline, loss and replay using Steps 62–65, 85, 89 and 95 | Separately approved device transport, clocks and network faults |
| 139 | Gate actuator integration | Trace controller intents through a simulated load and feedback using Steps 84 and 101 | Qualified interface, cutoff, travel, force and current |
| 140 | Obstacle detection | Combine Step 88 feedback faults with Step 139 output inhibition | Physical coverage, proof circuitry and stopping measurements |

Proceed in order from Step 136. Preserve distinct tests, corrections, documentation, commits and pushes for each step and one final affected regression record. Hardware holds do not block independent software checks. Submit verified scope for management review before counting anything. Preserve independent emergency egress and all existing safety, privacy and production release gates.

### Step 136 — ESP32 firmware

Management approved the five isolated designs at `d664687`. Step 136 adds an independently invoked simulated progress observer around the existing safety cycle. No network activity can refresh its heartbeat. Physical watchdog independence, reset, brownout and pin behavior remain pending.

### Step 137 — Secure device authentication

The disposable controller now requires trusted time, a matching key, verified server name and trust chain with TLS 1.3 mutual authentication. Step 137 isolated checks passed. Physical key protection and clock bootstrap remain pending.

### Step 138 — Backend–ESP32 communication

The private host consumes a start once on the issuing TLS connection, matching command, operation and start ID strictly before the projected deadline. Step 138 passed with simulated outcomes only.

### Step 139 — Gate actuator integration

The in-memory adapter and deterministic load passed native checks. The portable controller remains the sole source of motion decisions. No pin, driver or production dispatch changes.

### Step 140 — Obstacle detection

The native sensor-to-load matrix passed. Blockage during closure stopped travel immediately. Missing or invalid proof latched a fault, and holding reset or restoring the beam alone never resumed drive. Physical coverage and stopping measurements remain pending.

### Steps 136–140 — Final affected regression

Submitted for final management verification of isolated software only. Step 136 `56edb6f`, 137 `2a5cc83`, 138 `506d9f9`, 139 `7649b94` and 140 `3cacff2` retain separate evidence. The combined regression passed. Physical acceptance remains pending for all five. Steps 81–83, 121 and 134 remain open. Lifecycle writes, production access and physical dispatch remain disabled.

## 2026-12-28 — Partial software acceptance and proposed Steps 141–145

Management accepted isolated software verification for 136 `56edb6f`, 137 `2a5cc83`, 138 `506d9f9`, 139 `7649b94`, 140 `3cacff2` and combined regression `8f8439b`. **All five remain partial pending physical acceptance.** No additional completions. Step 135 remains the latest completed checkpoint. Progress remains **129/180 (71.67%), 51 remaining**. Steps 81–83, 121 and 134 stay open. Lifecycle writes and production access remain disabled.

[Joint proposal and physical acceptance matrix](docs/DECISIONS.md#steps-141145--proposed-gate-verification-and-commissioning-package) preserves the original Phase 9 numbering and titles. Management approved the software and desk review designs at `3ccfdcd`. Physical work remains blocked.

| Step | Original title | Remaining work without hardware | Physical hold |
|---|---|---|---|
| 141 | Safe gate closing | Passage edges, competing hazards and endpoint traces | Measure clearance, travel and stopping |
| 142 | Emergency exit and override | STOP and release priority across faults, reboot and manual commands | Independent unpowered release and cutoff |
| 143 | Connection failure handling | Link loss in travel, restart, replay and uncertainty reconciliation | Approved transport, clocks and actual network faults |
| 144 | Physical prototype | Assembly plan, revision and connector checks, staged readiness review | Qualified parts, procurement and witnessed assembly |
| 145 | Hardware safety testing | Measurement records, hazard coverage and negative release checks | Instrumented testing and independent sign-off |

After approval preserve separate evidence, commits and pushes per checkpoint and one affected combined regression. No physical work or deployment authority follows from software approval.

### Step 141 — Safe gate closing

Partial. Online and offline passage closure passed with exactly one movement per qualified edge. Physical travel, clearance and stop measurements remain pending.

### Step 142 — Emergency exit and override

Partial. Local STOP and release inhibited simulated drive in all seven states. Mechanical bypass with power absent and physical cutoff independence still require witnessed tests.

### Step 143 — Connection failure handling

Partial. Both remote directions stopped at the first simulated offline tick. No automatic restart or replay occurred. A new command after deliberate recovery succeeded. Physical transport, reboot persistence and clock bounds remain pending.

### Step 144 — Physical prototype

Partial. [FA-144 R1](docs/GateAssemblyPlan.md) records front and plan drawings, swept volume and bypass, dimensions to qualify, parts A–G, J1–J9 and five gated stages. Mechanical dimensions, quotes and physical assembly remain pending.

### Step 145 — Hardware safety testing

Partial. [FA-145 R1](docs/GateSafetyMatrix.md) and its [blank measurement index](docs/GateMeasurementRecord.csv) cover 19 safety rows. All physical records remain on HOLD. Qualified limits, measurements and independent signatures are outstanding.

### Steps 141–145 — Final affected regression

Submitted 141 `9e440fc`, 142 `7246eca`, 143 `23d78e5`, 144 `6536b51` and 145 `b16764d` for joint software and offline verification. All five remain partial. Preserve the physical holds for 136–140, open 81–83, 121 and 134, disabled lifecycle writes and production restrictions.

## 2026-12-28 — Phase 10 testing proposal

Management accepted software and offline evidence for Step 141 `9e440fc`, 142 `7246eca`, 143 `23d78e5`, 144 `6536b51`, 145 `b16764d` and combined regression `98428ea`. **All five remain partial pending physical acceptance.** Step 135 remains the latest counted checkpoint. Progress stays **129/180 (71.67%), 51 remaining**.

[Joint design and measurable criteria](docs/DECISIONS.md#steps-146150--risk-based-testing-proposal) follow the original titles. The five designs received joint approval for isolated testing at `f6b4e62`.

| Step | Original title | Evidence submitted for review |
|---|---|---|
| 146 | Unit testing | Matching permutations, malformed sets, delivery admission and handoff deadline |
| 147 | Integration testing | Source rollback, uncertain gate start, delivery deduplication and protected read recovery |
| 148 | End-to-end testing | One synthetic plan-based browser journey through suspension, withdrawal and explicit fallback |
| 149 | Multi-organization isolation testing | Paired tenant controls across pooled connections, sessions, templates, peers, delivery and delayed browser responses |
| 150 | Authentication security testing | Logout versus rotation, exact expiry and authority separation across actors |

Preserve separate tests, commits and verification records after approval. Reuse unaffected evidence and run one focused combined regression. No lifecycle writes, hardware activity, real enrollment, external delivery or production activation.

### Step 146 — Unit testing

Step 146 focused synthetic tests passed. Management verification pending.

### Step 147 — Integration testing

Step 147 passed the isolated rollback, lost-start and explicit read recovery workflow. Management verification pending.

### Step 148 — End-to-end testing

Step 148 synthetic subscription journey passed. Final management review pending.

### Step 149 — Multi-organization isolation testing

Step 149 paired isolation controls passed in isolation. Management review pending.

### Step 150 — Authentication security testing

Step 150 passed the isolated session races and cutoff checks. Management verification pending.

### Steps 146–150 — Final affected regression

Submitted 146 `05c7584`, 147 `72b760f`, 148 `eee734e`, 149 `3446d8a` and 150 `0088fda` together for final management verification. The affected regression passed on that tree. Progress stays **129/180 (71.67%), 51 remaining**. Preserve open Steps 81–83, 121 and 134 and the physical holds for 136–145. Organization lifecycle writes, physical operation, real biometric enrollment, external delivery and production access remain disabled.

## 2026-12-28 — Isolated approval through Step 150 and proposed testing package

Management approved isolated completion of Step 146 `05c7584`, 147 `72b760f`, 148 `eee734e`, 149 `3446d8a` and 150 `0088fda`, including final regression `68cc98e`. **134/180 (74.44%) completed, 46 remaining.** Steps 81–83, 121 and 134 remain open. Steps 136–145 retain physical holds. Organization lifecycle writes remain disabled.

[Steps 151–155](docs/DECISIONS.md#steps-151155--proposed-testing-package) received joint approval for isolated testing at `08f637c`. Each retains its original number and a separate test record, commit, push and management checkpoint.

| Step | Original title | Approved isolated test scope | Remaining boundary |
|---|---|---|---|
| 151 | API security testing | Request byte limits, literal search, validation and authorization denials, replay, redaction and restricted grants | No additional API or worker authority |
| 152 | Biometric privacy and retention testing | Reconcile eligibility, encrypted records, removal and preserved history | O06 retention approval and independent erasure assurance pending |
| 153 | Facial recognition accuracy testing | Frozen matching rules and aggregate error accounting | Partial until authorized representative human validation |
| 154 | Anti-spoofing testing | Challenge continuity boundaries, late replies and failure isolation | Partial until approved presentation testing with representative equipment |
| 155 | Performance and load testing | Mixed workloads, p95 recognition time, delivery throughput, resource use and contention | Human latency and production capacity remain unverified |

See the [API, privacy and load evidence](tests/database/README.md#step-151--api-security-testing) and [synthetic vision evidence](tests/vision/README.md#step-153--facial-recognition-accuracy-testing). The separate checkpoints below await management verification. All privacy, safety and production gates remain in force.

### Step 151 — API security testing

Step 151 passed on isolated HTTPS and PostgreSQL. Final management verification pending.

### Step 152 — Biometric privacy and retention testing

Step 152 isolated privacy checks passed. Retention assurance remains partial under O06. No retention job or organization lifecycle writes ran.

### Step 153 — Facial recognition accuracy testing

Step 153 remains partial. Frozen scoring and reporting checks passed. Representative human validation under O04 requires separate approval.

### Step 154 — Anti-spoofing testing

Step 154 remains partial. Synthetic continuity and attempt isolation passed. O01 presentation resistance requires separately authorized representative validation.

### Step 155 — Performance and load testing

Step 155 passed the isolated mixed workload. Recognition p95 was 1,071.045 ms with 100/100 correct matches. All 32 profiled HTTPS reads and 100 local jobs reconciled. Deployment capacity and production NFR01 remain open.

### Steps 151–155 — Final affected regression

Submitted for final management verification. Isolated API checks `675b8b4` and load measurements `3d2860c` passed. Privacy `75798b5` retains the O06 retention and erasure hold. Accuracy `1f63330` and presentation checks `6e368d5` remain partial pending representative external validation. No change to approved progress.

## 2026-12-28 — Management disposition and proposed Steps 156–160

Management approved isolated completion of Step 151 `675b8b4` and Step 155 `3d2860c`, including combined regression `16a6e8e`. Only these two main steps increase the count to **136/180 (75.56%), 44 remaining**.

| Accepted partial evidence | Still required before completion |
|---|---|
| 152 `75798b5` | O05/O06 approved retention, legal holds, deletion reconciliation on restore, selective erasure and independent backup assurance. Expired ciphertext was unavailable but remained stored. |
| 153 `1f63330` | O04 representative, independent human accuracy evaluation with authorized participants, equipment, held-out trials and predefined error limits. Synthetic accounting cannot qualify accuracy. |
| 154 `6e368d5` | O01 approved representative presentation testing by attack type, genuine-user and accessibility results, camera and trusted capture review. Synthetic continuity cannot establish physical presence. |

[Joint design review](docs/DECISIONS.md#steps-156160--proposed-verification-and-configuration-package) was approved for isolated work at `8563dd2`. Original numbering and phase boundary retained. Final verification is separate.

| Step | Original title | Proposed checkpoint | Remaining external gate |
|---|---|---|---|
| 156 | Backup and restoration testing | Two isolated tenants, pre/post-revocation snapshots, corruption rejection, restore quarantine and scoped recovery | Trusted deletion and revocation replay, backup policy and actual recovery objectives |
| 157 | Hardware reliability testing | Repeatable native endurance and interruption traces, mapped to dual-target emulator coverage | Qualified components, signed physical limits, measurements and independent witnesses |
| 158 | User acceptance testing | Eight scripted outcomes across four actors with accessible recovery and privacy checks | Authorized users and role-specific sign-off |
| 159 | Bug fixes and optimization | Prioritized issue dispositions, reproducible fixes only, measured comparisons where warranted | Any unresolved critical finding remains a release blocker |
| 160 | Production environment configuration | Phase 11 offline contract and negative configuration tests with release disabled | Actual deployment assurance and production approval |

After joint approval, test, correct, document, commit and push each numbered checkpoint separately. Reuse unaffected evidence, run one final affected regression and submit all five for management verification. Keep Steps 81–83, 121, 134, 136–145 and 152–154 open. Organization lifecycle writes and production operations remain disabled.

### Step 156 — Backup and restoration testing

Isolated restore checks passed. Keep production recovery and erasure partial under O05/O06.

### Step 157 — Hardware reliability testing

Native and dual-target reliability traces passed. Step 157 stays partial pending FA-144/145 physical qualification.

### Step 158 — User acceptance testing

All eight scripted outcomes have automated evidence. Step 158 remains partial until authorized independent user acceptance.

### Step 159 — Bug fixes and optimization

Defect review recorded. Corrected five obsolete pending items. No reproducible runtime regression warranted code changes or optimization. Step 121 remains separately blocked.

### Step 160 — Production environment configuration

Offline configuration tests passed. Production release remains blocked. All seven switches default off and explicit enabling fails.

### Steps 156–160 — Final affected regression

Submitted for final management verification on 2026-12-28. Step 156 `47199cc` retains external recovery and erasure holds. Step 157 `06e515c` requires physical qualification. Step 158 `7efc3a0` requires independent user sign-off. Step 159 `660b0d1` records issue dispositions and the tracking correction. Step 160 `a3bc086` verifies the offline contract only. No new completions counted. Progress remains **136/180 (75.56%), 44 remaining**.

## 2026-12-28 — Management disposition and Phase 11 proposal

Management approved Step 159 `660b0d1` only. The review corrected obsolete tracking entries and retained the measured performance baseline. Management accepted partial isolated verification for Step 156 `47199cc`, Step 157 `06e515c`, Step 158 `7efc3a0` and Step 160 `a3bc086`, including regression `918cc8b`. Only one completion was added. **137/180 (76.11%), 43 remaining**.

Retain the original [Phase 11 sequence](docs/roadmap-archive-2026-12-21.md#phase-11--deployment). The [five proposed designs and acceptance criteria](docs/DECISIONS.md#steps-161165--isolated-deployment-rehearsals) received isolated approval at `56cd090`. Each row separates the work possible on existing equipment from the evidence needed for real deployment.

| Step | Original title | Proposed local checkpoint | External evidence still required |
|---|---|---|---|
| 161 | Backend deployment | Two clean package builds, isolated worker startup, failure, shutdown and compatible rollback | Target host isolation, signed provenance and representative capacity |
| 162 | Database deployment | Guarded disposable provisioning, verified TLS, ledger and privilege comparison, failed migration and restore hold | DBA sign-off, real recovery objectives, revocation replay and erasure assurance |
| 163 | Frontend deployment | Two clean builds, four protected entries, header checks and rollback without mixed assets | Approved origins, hosting boundary and real release verification |
| 164 | HTTPS configuration | Separate disposable trust chains, refusal cases, renewal and live revocation | Operational PKI, DNS, device custody and renewal evidence |
| 165 | Secrets management | Synthetic custody permissions, rotation, revocation, outage, recovery and leak checks | Approved external custody, key recovery, rotation and independent review |

Reuse the existing Windows workstation and temporary local fixtures with no new paid services. Step 161 can use the existing disposable schema and TLS fixtures. Recheck shared boundaries once after the later steps. After approval retain a focused test record, correction history, elapsed time, commit and push for each step, followed by a combined regression and management review. No production rollout follows from a local pass.

External recovery and erasure (156), physical reliability (157), independent user acceptance (158) and production assurance (160) remain outstanding. Preserve Steps 81–83, 121, 134, 136–145 and 152–154. Organization lifecycle writes and all release switches stay disabled.

### Step 161 — Backend deployment

Management approved the isolated package at `56cd090`. Step 161 passed locally. Signed provenance, live host isolation and capacity remain pending.

### Step 162 — Database deployment

Disposable PostgreSQL deployment passed. Keep independent DBA review, production certificate custody, recovery and erasure holds.

### Step 163 — Frontend deployment

Two local offline builds and four protected browser entries passed. Actual hosting, proxy, cache and domain qualification remain pending.

### Step 164 — HTTPS configuration

TLS rehearsal passed. Operational PKI, trusted time, real device custody, public domains and renewal drills remain pending.

### Step 165 — Secrets management

Isolated policy and custody checks passed. External key management, hot rotation, incident response and independent recovery assurance remain open.

### Steps 161–165 — Final affected regression

Submitted for final management verification. Local evidence passed for backend `a8b0681`, database `810119a`, frontend `f49ed67`, HTTPS `0c0590b` and secrets `e56fa59`. All five remain partial for actual deployment assurance. Approved progress remains **137/180 (76.11%), 43 remaining**.

## 2026-12-28 — Partial deployment evidence and proposed Steps 166–170

Management accepted partial isolated verification for 161 `a8b0681`, 162 `810119a`, 163 `f49ed67`, 164 `0c0590b` and 165 `e56fa59`, including combined regression `5b0c0f2`. No completions were added. **137/180 (76.11%), 43 remaining**.

The [original roadmap](docs/roadmap-archive-2026-12-21.md#phase-11--deployment) closes Phase 11 at 169 and starts Phase 12 at 170. The [five designs](docs/DECISIONS.md#steps-166170--local-verification-and-delivery-review) received isolated management approval at `27e780f`. The first four build a local release evidence record. The fifth checks which materials can safely be shared for university review.

| Step | Original title | Local work after approval | Independent acceptance still required |
|---|---|---|---|
| 166 | Automated backups | Simulate UTC scheduling, duplicate triggers and interrupted encrypted writes. Restore into quarantine and test retention decisions without purging. | Approved schedule, recovery objectives, protected storage, key recovery and deletion assurance |
| 167 | Monitoring and error reporting | Bound health probes and redacted diagnostics. Test alert routing, loss, resource limits and recovery with local sinks. | On-call ownership, approved thresholds, protected monitoring and escalation drills |
| 168 | CI/CD pipeline | Run affected checks and reproducible builds on demand in a clean offline workspace. Reject unsafe inputs and hand off a digest for review. | Independent release approval and any future hosted automation or spending decision |
| 169 | Production verification | Reconcile requirements, holds, approvals and rollback evidence. Exercise a release decision that stays blocked. | Independent operational, privacy, security, safety and management sign-offs on the actual target |
| 170 | Final GitHub organization | Audit repository organization, exposure and branch references. Validate a sanitized reviewer inventory against available instructions. | Owner-confirmed access and protection settings, university rubric and final submission permission |

After approval, test, correct, document, commit and push each checkpoint separately. Carry the Step 166 result into Step 167, run both under Step 168, and give Step 169 the revision-bound evidence. Step 170 may reference only the public-safe subset. Run one affected regression, then request final verification. No step earns credit from a proposal or incomplete external assurance.

### Remaining work possible without equipment, participants or production

- **Earlier holds.** Maintain existing synthetic evidence. Local work includes reviewing the Step 121 integration gaps, diagram and parts consistency for 83, 134 and 136–145, and the protocol, retention, scoring, accessibility and evidence forms for 81–82 and 152–158. Reuse the tested lifecycle barrier, simulator, emulator, load and browser results. Separate approval is needed for lifecycle integration. No desk review substitutes for measurements, authorized subjects or independent acceptance.
- **Operations.** Steps 160–165 already supply the local preflight, package, database, static build, TLS and custody fixtures. The remaining local checks are the five rows above and any corrections they demonstrate. Keep live deployment, provider and physical validation open.
- **Later delivery planning only.** Steps 171–176 can reconcile diagrams and prepare API, installation, user, technical and test documentation. Steps 177–180 can draft the report and slides, rehearse a synthetic demonstration and check a local submission archive. These remain future checkpoints. Faculty requirements, independent evaluation and delivery cannot be inferred. The postponed Step 12 remains historical with Step 114 evidence counted once.

No production admission, lifecycle writes, physical capture, real enrollment, production biometric authorization, external delivery or hardware dispatch. No hosted automation, paid service, permission change, publication or merge into main.

### Step 166 — Automated backups

Isolated designs approved at `27e780f`. Synthetic schedule and quarantined restore passed. Persistent scheduling, storage resilience, O05/O06 retention and real recovery approval remain pending.

### Step 167 — Monitoring and error reporting

Local health, overload, safety isolation and incident controls passed. Staffing, routing and production thresholds remain open.

### Step 168 — CI/CD pipeline

Local PowerShell verification passed. Production and hosted automation remain blocked. No deployment or publication path.

### Step 169 — Production verification

Readiness review reconciled 52 requirements and 15 open decisions. Production remains BLOCKED, including all seven switches. Only independent real-target evidence and management review can revisit this hold.

### Step 170 — Final GitHub organization

Local source handoff rehearsal passed. Owner confirmation, licensing, university rules and publication approval remain outstanding.

### Steps 166–170 — Final affected regression

Submitted for joint management review. Backups `971d7eb`, monitoring `06e25e0`, local pipeline `840396f`, release review `c970845` and handoff review `f2784a9` passed isolated verification. No additional completions. All seven switches disabled.

## Phase 12 — Approved documentation scope for Steps 171–175

Management accepted partial isolated verification only for Step 166 `971d7eb`, 167 `06e25e0`, 168 `840396f`, 169 `c970845` and 170 `f2784a9`, including combined regression `dd7d533`. No additional completions. **137/180 (76.11%), 43 remaining**.

[Joint design and acceptance criteria](docs/DECISIONS.md#steps-171175--fyp-delivery-documentation) approved at `5d02ebc`. Preserve original titles, the 180-step denominator and all external holds.

| Step | Proposed checkpoint | Evidence required |
|---|---|---|
| 171 | Update all design diagrams | Eight editable source and PNG pairs reconciled with current contracts and labeled simulation boundaries |
| 172 | API documentation | All route variants mapped in both directions, typed synthetic examples checked and denial cases traced |
| 173 | Installation guide | Clean Windows rehearsal, isolated database, four ready entries, failure recovery and cleanup |
| 174 | User manual | Four role walkthroughs with positive and restricted or recovery evidence |
| 175 | Technical documentation | Linked maintainer index, two traced workflows and coverage of 52 requirements and 15 decisions |

After approval use separate verification, commits and pushes in order, then one affected regression and joint management review. Retain the [production holds](docs/ReleaseReview.md) and [handoff prerequisites](docs/DeliveryReview.md).

### Step 171 — Update all design diagrams

Eight editable diagram pairs reconciled at the approved baseline. Local verification passed. Final management review pending.

### Step 172 — API documentation

[API reference](docs/API.md) and searchable generated catalog verified against all eight local service compositions.

### Step 173 — Installation guide

Windows setup and offline replay guide linked from README. Disposable smoke and normal launch passed.

### Step 174 — User manual

Role-specific walkthroughs linked from the README. Independent user acceptance remains open.

### Step 175 — Technical documentation

Technical index and README navigation link architecture, implementation, evidence and holds. Existing release matrix retained as the evidence register.

### Steps 171–175 — Combined documentation verification

Submitted 171 `64c9b49`, 172 `e8c4d0b`, 173 `87bc411`, 174 `6c9fd07` and 175 `210c6d9` with the combined export correction for management verification. Production remains BLOCKED.

## Final design package — Steps 176–180

Management approved local documentation completion for 171 `64c9b49`, 172 `e8c4d0b`, 173 `87bc411`, 174 `6c9fd07` and 175 `210c6d9`, including combined verification `28094c6`. **142/180 (78.89%), 38 remaining.** Native Draw.io fidelity, installation on a fresh machine, independent user acceptance and external assurance remain unverified.

[Joint design and measurable acceptance criteria](docs/DECISIONS.md#steps-176180--final-delivery-design) were approved at `f0c8962` for isolated execution only. Keep the [original titles](docs/roadmap-archive-2026-12-21.md) and one evidence record and commit per step. No release or submission is authorized.

| Step | Proposed output | Dependency |
|---|---|---|
| 176. Test results documentation | Evidence index, benchmark comparisons, failures and open gates | Existing results and release matrix |
| 177. Final FYP report | Referenced academic report with traceable claims | Reviewed evidence index and diagrams |
| 178. Presentation slides | Defense narrative, visuals, notes and fallback cues | Report claims and verified visuals |
| 179. Live demonstration preparation | Synthetic runbook, rehearsal and offline fallback | Working isolated installation and slide cues |
| 180. Final project delivery | Reproducible private candidate and signed-off checklist | Frozen source, reviewed 171–179 outputs and separate handoff permissions |

## Recovery roadmap

### Final owner action checklist — Packages A–G

Use each row below as one sign-off item. Record responsible person, reviewed revision, evidence location, date, residual risks and independent approval per step. No row is closed by this review. Start policy, licensing and quotation reviews in parallel. Clear dependencies before commissioning, collecting participant data or operating services. Keep university submission and production release decisions separate.

| Local checkpoint | Evidence to retain and reuse |
|---|---|
| A · 121 · `b1e7de0` | Disposable authority, supervised gateway and drain tests. Protected initial administrator delivery remains blocked pending separate binding approval. |
| B · 152, 156, 166 · `7b52f52` | Shadow retention, restriction witness, quarantined fallback and scheduled recovery. No real purge or admission. |
| C · 136–138 · `5ffd342` | Two QEMU targets with host-side authentication and command correlation. |
| D · 139–143 · `ddc242f` | Loaded emulated movement, interlocks, stop, release and inhibited recovery. |
| E · 160–162, 164–165 · `b3ec41a` | Ordinary deployment rehearsals and segregated archive-only 0035. Step 163 retains its own earlier frontend evidence. |
| F · 167–169 · `360f63f` | Bounded reporting, local verifier and release review. Independent sign-off absent. |
| G · 170, 180 · `2022fea`, `caea23e` | [Private delivery review](docs/DeliveryReview.md). Verify the candidate independently before any distribution. |

### Owner action register

This register accounts for **33 distinct outstanding numbers** after management approved local Step 12 reconciliation. Each appears once under its primary dependency. Owner labels identify requested responsibilities. Named assignees and evidence require confirmation. The active revisions for 81–83 remain in force. Keep Step 114 counted once.

| Primary dependency and responsible owner | Steps | Next action and evidence needed for closure |
|---|---|---|
| [ ] Software • management, platform, security and DBA | 121 | Keep ordinary writes disabled. Approve a protected initial delivery contract separately. Review migration and grants, real worker cutover, approval trust, gateway exclusivity, fencing and recovery evidence separately before any enablement. |
| [ ] Hardware • Windows operator and host administrator | 81 | Retain accepted blank-target capture. Witness [preview, contention, release, permission denial and restoration](docs/WindowsCameraVerification.md) with no people. Record any unavailable device-disable privilege. |
| [ ] Hardware • engineering and purchasing owners | 83, 134 | Qualify exact parts, quotations within $50, pin and voltage compatibility, current margins, protection and mechanical fit against the [purchase review](docs/GatePurchaseReview.md). Procurement needs separate authorization. |
| [ ] Hardware • firmware and security owners | 136–138 | After qualification, authorize a load-inhibited bench and witness startup, watchdog, hardware identity and key storage, enrollment, revocation, replay and communications loss. Keep emulator results separate. |
| [ ] Hardware • controls and safety reviewers | 139–143 | Verify inhibited outputs, position and obstacle sensing, cutoff, passage and closure, independent emergency exit, STOP and power/network interruption. Require witnessed safe defaults and deliberate recovery before any further motion. |
| [ ] Hardware • prototype lead and independent safety witness | 144–145, 157 | Qualify [assembly](docs/GateAssemblyPlan.md), record the as-built revision and complete the [safety matrix](docs/GateSafetyMatrix.md) with calibrated measurements. Authorize endurance and interruption testing only after clearance. |
| [ ] Participants • institution, privacy lead and consenting participants | 82, 153–154 | Require 81, approved [protocol](docs/PhysicalBiometricPilot.md), deletion controls and separate individual consent before capture. Separate pilot, held-out accuracy and presentation testing. Record errors, sample limitations and deletion evidence. |
| [ ] Participants • independent user reviewers | 158 | Witness [eight tasks](docs/UserAcceptance.md), actual zoom, devices and assistive technology. Record role-specific outcomes, defects, retests and signatures. Step 12 closure confers no human acceptance. |
| [ ] Deployment • privacy and custody owners | 152 | Resolve O05/O06 retention, exceptions and legal holds. Demonstrate selective erasure across live data, keys, replicas, restores and archives before collecting human data. |
| [ ] Deployment • DBA, storage and recovery owners | 156, 166 | Approve recovery objectives, immutable storage, schedule and retention. Witness independent ledger completeness, key recovery, supervisor loss and quarantined restoration without authority revival. No real pruning approval implied. |
| [ ] Deployment • operations, DBA and security | 160–165 | Qualify target configuration, secret custody and rotation, HTTPS and device trust, then database, backend and frontend installation, isolation, readiness and rollback. Supply independent evidence for each target. |
| [ ] Deployment • operations, provider and release owners | 167–169 | Confirm monitoring and escalation, provider isolation, advisory freshness, CI costs and independent protected review. Keep CI local unless authorized. Reassess [production gates](docs/ReleaseReview.md) last. |
| [ ] University and owner approvals • repository owner and university liaison | 170, 180 | Confirm repository governance, attribution, licensing, permitted distribution and university instructions. Independently compare the [private candidate](docs/DeliveryReview.md) digests, re-stage and re-review any changed scope, obtain exact handoff authority and preserve submission and acknowledgement separately. |

### Focused recovery decision

Management accepted the first recovery evidence at `f6acca1`. Only Step 12 closes locally. Prioritize 121 alone because transport admission, database privileges and proof validity must change together. After approval establish private database boundaries, migrate actual issuers and consumers, fence all transport paths, then verify cutover and failure ordering. Keep recovery 152, 156 and 166 partial under their independent evidence requirements. No new roadmap numbers or authority for unrelated work.

### First recovery package — historical approved scope

The [five recovery designs](docs/DECISIONS.md#recovery-design-for-steps-12-121-152-156-and-166) revisit original numbers by dependency. This revision moves four approved deliverables out of the open register. It adds no step, changes no acceptance threshold and grants no new execution authority.

| Original checkpoint | Approved local scope | Closure dependency |
|---|---|---|
| 12. UI/UX design | Reconcile the archive with 114, the current navigation and later accessibility evidence. Correct stale descriptions and test only demonstrated gaps. | Management must decide whether distinct evidence satisfies the postponement. Preserve independent human checks. |
| 121. Organization and location management | Extend the disposable barrier to all send paths and proof consumers. Test durable revisions, restricted identities, dual approval, crash fencing and bounded drain. | Platform, DBA and provider assurance of exclusive transport and safe cutover. Lifecycle writes stay disabled. |
| 152. Biometric privacy and retention testing | Model expiry, holds, selective disposal and durable deletion evidence with synthetic policies. | Privacy and institutional policy plus custody evidence under O05/O06. |
| 156. Backup and restoration testing | Replay independent restrictions against stale synthetic snapshots using 121 revisions and 152 deletion records. Verify quarantine. | Independent ledger, key recovery, approved objectives and witnessed recovery. |
| 166. Automated backups | Test supervisor loss, verified publication, dry-run retention and scheduled restore via 156. | Storage resilience, operational scheduling, monitoring and authorized retention. |

Preserve separate evidence, commits and management decisions for each checkpoint. If an upstream dependency is blocked, continue independent fixture work and clearly mark missing integration. No recovery step counts until its remaining conditions and final review pass. Preserve the broader sequence below for later authorization.

### Recommended sequence after the local Step 180 rehearsal

1. Start owner and university clarification early for 170 and 180. Reconcile the candidate against confirmed rules before closing 180. If the university allows a limited synthetic submission, disclose pending gates and obtain explicit approval of that scope.
2. Prioritize 121 and the policy portions of 152, 156 and 166. In parallel schedule blank-target 81, component qualification 83/134 and independent synthetic usability 158. Avoid waiting on hardware for software work.
3. Once approved, run 82 before independent 153/154. In parallel use 144 as a staged build record, test 136–138 with outputs inhibited, verify sensors and independent cutoff before any separately authorized movement in 139–143, then close 144/145 before 157.
4. Under a separate external mandate qualify 160, 165 and 164, then 162, 161 and 163. Finish recovery and provider drills, 167 and 168, then reassess 169 last. Reopen affected evidence after any revision. No successor step numbers are created.

### Step 176 — Test results documentation

Management approved isolated execution at `f0c8962`. The results companion links existing evidence and preserves external limitations.

### Step 177 — Final FYP report

[Academic manuscript](docs/Report.html) and [eight-page review PDF](docs/Report.pdf) trace objectives to requirements, method, evidence and limitations. Figures reuse the Step 171 boundary and activity exports.

### Step 178 — Presentation slides

Edit docs/Defense.html directly. Keep the two diagram PNGs adjacent. Use arrows, Home and End to navigate, N privately for presenter notes. The ten-slide docs/Defense.pdf excludes notes. Slides 7–8 transition to the demonstration or dated repository evidence.

### Step 179 — Live demonstration preparation

The docs/Demonstration.md runbook extends the isolated presenter walkthrough. Profile 148 now explicitly tests denial after withdrawal before granting independent access. Checkpoint diagnostics use expected labels and command states only.

### Step 180 — Final project delivery (partial)

Private candidates A and B freeze 2c8f107. See docs/DeliveryReview.md for manifests, exact digests and remaining sign-offs. Staged only, unsubmitted and uncounted.

### Steps 176–180 — Combined documentation and private delivery verification

Submitted for management review only. Results d3c1e73, report 48debc6, defense 8af24b7, rehearsals 2c8f107 and private staging f043765. No new completion counted.

### Recovery 12 — Reconcile UI design and restore menu focus

Management approved the five recovery designs at ead5577. The Step 12 review in docs/InterfaceDesign.md reconciles the archived title with 114 and later roles, corrects outdated navigation descriptions and adds Escape dismissal with trigger focus in the mobile menu. Recommend local reconciliation for 12 only, subject to management review. No duplicate credit for 114. Screen-reader, device, actual toolbar zoom and attended acceptance remain open.

### Recovery 121 — Extend the disposable lifecycle fence

Extended isolated121 with interrupted and repeatable two-tenant backfill, forced-RLS revision tickets, four execute-only test identities, atomic admission through live notification preparation and challenge destination binding. The recording endpoint is a single inherited pipe. Actual supervisor loss and child termination exercise quarantine. No deployment grant or lifecycle switch changed. Partial. Ticket tests do not retrofit all live issuers, pending approvals or enrolled device consumers. The application platform transition still has no approved executable grant. Only the disposable observer performs fixture transitions. The private recording pipe does not fence legacy adapters or prove OS-wide transport exclusion. Full cutover, mixed-worker and process-tree attestation, all STOP/closure and provider races remain gates. Lifecycle writes stay disabled.

### Recovery 152 — Check retention selection and transactional deletion records

Added bounded dry-run disposition, independent generation and hold checks, observed renewal lock contention, restart, key separation controls and transactional deletion evidence inside disposable profile 152. No purge scheduler or production changes. Partial pending O05/O06, institutional policy and external selective erasure evidence. Synthetic key separation and reconnection do not demonstrate physical deletion or real custody recovery.

### Recovery 156 — Reconcile the stale disposable restore

Added an independent in-memory signed witness over the quiescent synthetic source. The witness binds the stale archive digest, tenant, synthetic revision, policy and ordered generation changes. Replay updates the disposable restore only, with each event and its checkpoint committed together. Partial. Both targets remained quarantined. The synthetic head is separate from the archive but still process-local. No disaster-durable witness, live lifecycle integration, external erasure, real key recovery or recovery objective approval claimed.

### Recovery 166 — Recover scheduled publication after supervisor loss

Added a disposable SQLite publication ledger outside the source cluster, independent ephemeral authentication and recovery keys, atomic no-overwrite publication and a verified older restore path. The test custodian supplies sealed archives from the existing synthetic schedule to fresh one-shot processes. Partial. No persistent timer or pruning. Only the publication supervisor was destroyed, with the independent synthetic custodian retained. Durable off-host custody, storage guarantees, service identities, operating targets and witnessed disaster rehearsal remain pending.

### Recovery 121 follow-up — Pin reserved approvals and verify offline closure

The disposable drain now binds both exact signed assertions to the reserved request so new assertions for the same identities cannot finish an old reservation. The remaining application integration and external gates still apply.

### Recovery combined — First recovery package verification

Submitted 12 (6a0511d) for a distinct local reconciliation decision. Retain partial 121 (831c224 and 1a1677a), 152 (9cc2bf1), 156 (eac5b05) and 166 (7ba85b0). No additional credit or change to the frozen delivery candidate. Live issuers, provider fencing and platform writes remain blocked. No purge, external storage, independent recovery assurance, operational release or further recovery package authorized.

### Step 121 isolated execution checkpoint

Migration base `f5750e4` and the application rehearsal extend the single open 121 checkpoint. Real domain workers, loopback delivery, independent exit observation and dual-approved transactions have run against disposable PostgreSQL. Keep lifecycle writes disabled everywhere else. Remaining acceptance precedes management review. The 33-step owner register remains in force.

### Step 121 • credential generation and interruption checkpoint

The disposable application run checked separate worker logins, interrupted backfill, protected transitions, concurrent capture and password authorization, gateway loss and database restart. The unresolved admission stayed fenced through restart. Keep production and ordinary lifecycle writes disabled pending the remaining acceptance and independent assurance.

### Step 121 • isolated application evidence submitted for review

Management authorized this one recovery step at `222e5dc`. Review the database extension (`f5750e4`), application and transport (`b125b93`), generation and interruption checks (`eeb9e9d`) and the [consolidated race evidence](tests/database/README.md#step-121-race-and-failure-verification). No new roadmap credit. **147/180 (81.67%), 33 outstanding.**

Disposable verification covers both orders of refresh, enrollment and password use relative to lifecycle work, paused recognition, a stale controller start, in-flight movement deferral, paired approvals, receipt reconciliation and fail-closed restart. Maintain the ordinary 0034 path. The [authority disposition](docs/DECISIONS.md#step-121--safety-and-authority-disposition-for-review) identifies the isolated changes. Keep all seven release switches off. Resolve remaining evidence gaps and require independent management, database, host, security, provider, privacy and recovery approval before any adoption. No further recovery package is authorized here.

## Recovery audit and proposed packages

**2026-12-29 • 147/180 approved (81.67%), 33 outstanding.** Management accepted the four isolated Step 121 milestones through `683f73e` as partial. The [owner register](#owner-action-register) remains the unique accounting list. The rows below partition those same numbers by next useful software action. No step has evidence for unconditional closure by Codex alone. These packages are proposed for review, with independent checkpoints per number. Do not start a package from this audit.

### Local work in priority order

| Order | Steps | Deliverable possible without physical or external access | Acceptance boundary |
|---|---|---|---|
| A | 121 | Close the [application integration gaps](docs/DECISIONS.md#2026-12-29--step-121-software-completion-audit). Prioritize exact grants and mixed workers, persistent channels, supervised drain and recovery, then the guarded initial enrollment path. | Exercise actual consumers with current, stale and sibling controls. Keep unsupported delivery closed. No ordinary cutover. |
| B | 152, 156, 166 | Connect the existing [shadow deletion records](tests/database/retention_recovery.py), [restriction witness](tests/database/restriction_ledger.py) and [scheduled archive recovery](tests/database/backup_schedule.py). The witness currently enumerates selected application tables and the archive rehearsal uses version 34. Compare deletion generations, holds, tenant state, pending approvals, authority revisions and unresolved admissions on pre/post-change restores. | Start with 0034. After A, separately rehearse disposable 0035. Never restore login OIDs as trusted credentials. Missing or stale evidence, key loss, interrupted replay and an older fallback must keep admission blocked. No actual deletion, service admission or retention schedule. |
| C | 136, 137, 138 | [ESP32 entry](firmware/esp32/main/main.c) runs startup and regression checks. The authenticated software controller runs separately. Link the existing control cycle and command contract through an output-inhibited build using the existing emulator transport where supported. Check certificate expiry, reconnect and stale command handling against the same backend. | Record what actually crosses the emulator boundary. Stop at an unsupported peripheral or transport. A protocol change needs approval. No claim of board key protection or physical timing. |
| D | 139, 140, 141, 142, 143 | After C, route existing fake load and sensor traces through that integrated cycle. Exercise only previously separate boundaries, including lost acknowledgement during closing, stale feedback, local STOP/release and reconnect. | Reconcile event order and zero unintended restart across the integrated path. Reuse native timing and dual-target evidence. No new hardware drivers or physical safety credit. |
| E | 160, 161, 162, 164, 165 | After A/B, compare the changed role, package, trust and custody inventories with the offline validator and clean releases. Check that ordinary bundles exclude activation of disposable authority, stale credentials cannot return on rollback and missing custody fails closed. | Require a clean 0034 target, separate quarantined rehearsal, explicit disabled switches and redacted diagnostics. Rebuild only affected artifacts. No external certificates, secrets or deployment. |
| F | 167, 168, 169 | Map unresolved drains, missing witnesses and recovery holds to existing bounded reporting and local verification selection. Refresh the [release evidence snapshot](docs/ReleaseReview.md) for changed requirements, decisions and rollback triggers. | Demonstrate redacted, deduplicated reporting and affected-suite selection without hosted CI. Missing or expired approval remains BLOCKED. No new alert service. |
| G | 170, 180 | After the candidate revision is selected, refresh inventory, links, provenance and exposure review. Regenerate two private exports using the [existing delivery review](tests/database/delivery_review.py), compare digests and verify extracted instructions and smoke checks. | This is possible locally after changes settle. Do not regenerate on every audit. Distribution rights, independent review, submission and acknowledgement stay separate. |

**No additional independent software task justified at this revision** for the following eleven numbers. Preserve prior evidence. Reopen software work only on a new input, demonstrated defect or affected dependency.

* **81, 83, 134** require attended Windows checks or exact supplier parts and quotations. Recheck compatibility against selected revisions only.
* **82, 153, 154, 158** have protocols, scoring or scripted journeys. Only authorized observations can supply human accuracy, presentation resistance or user acceptance. Aggregate approved de-identified results when available.
* **144, 145, 157** have assembly, safety and endurance preparation. Reconcile measured as-built records and failed traces when available. More simulated cycles cannot supply measurements.
* **163** has reproducible four-entry local build and rollback evidence. Recheck only changed assets, origins or session contracts. Target-host assurance remains external.

### Prioritized owner checklist

1. **University liaison and repository owner, now.** Obtain written prototype scope, required physical and participant evidence, format, deadline, visibility, licensing and submission authority. Identify independent reviewers. Resolve whether any proposed simulation-only presentation is acceptable. No inferred waiver.
2. **Platform, security, privacy and DBA leads, in parallel.** Review the 121 trust and grant boundary, credential retirement and process isolation. Confirm O05/O06, hold and deletion rules, key custody, recovery objectives, immutable witness storage and authorized recovery roles before any live treatment.
3. **Windows operator and engineering owner.** Finish blank-target Step 81 with settings restored. Resolve exact parts, measured limits and the $50 ceiling before requesting separate procurement authority. Require qualified wiring, inhibited bench and independent safety review before powered motion and witnessed endurance.
4. **Institution and independent evaluators.** Obtain protocol approval, individual consent and deletion safeguards before human capture. Separate calibration from held-out recognition and presentation tests. Arrange independent eight-task usability review, record defects, retests and signatures. Usability review with synthetic identities need not wait for a physical gate.
5. **Operations and provider owners.** Decide whether a deployment target is authorized. Require verified issuer and provider control, network isolation, key rotation, backup restoration, monitoring escalation, cost limits and independent release review before activation. No account creation or deployment is implied.
6. **Submission owner.** Freeze and independently verify the permitted revision and digests, authorize the exact private handoff and retain acknowledgement. Do not count 180 on packaging alone.

**University prototype and commercial production.** The local evaluation can demonstrate synthetic workflows, simulated movement, emulation, measured isolated performance and documented limitations. The university decides what it will accept. Commercial operation additionally requires verified live infrastructure, providers, physical safety, privacy controls, operational recovery and independent approvals. Any applicable human, hardware or institutional prerequisites still apply to prototype work. Acceptance of a university demonstration cannot close unverified roadmap items or release any of the seven switches.

### Package A • Step 121 authority checkpoint

Management approved the audit at `80263eb` and authorized Package A alone. Disposable credential retirement, signature comparison and established channel tests passed. Keep 147/180 approved and 33 checkpoints open pending applicable review. Ordinary deployment remains at 0034.

### Package A • transport checkpoint

After `1ed554e`, the supervised queue and challenge paths passed separate interruption and uncertain settlement checks. Continue only the final Step 121 application regression and original-request review. No owner gates have changed.

### Package A • submitted for management verification

Step 121 remains partial. Milestones `1ed554e` and `8a1b71e` and the [final application evidence](tests/database/README.md#package-a--final-verification-scope) address the approved isolated scope. Ordinary 0034 compatibility passed. Keep the [initial enrollment hold and external approvals](docs/DECISIONS.md#package-a--acceptance-boundary) separate. No migration, production setting or remaining package was activated. **147/180 (81.67%), 33 outstanding.**

### 2026-12-29 — Package B · 152 · Biometric retention

Management accepted Step 121 Package A (`1ed554e`, `8a1b71e`, `b1e7de0`) as partial. Protected initial administrator delivery and external assurance remain on hold. Management authorized only Package B. The existing independent witness now signs tenant state, consent, encrypted template digests, removed generations, shadow holds and receipts. It checks each lost template against its exact deletion record. Partial. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 156 quarantined restoration, ordinary 0034 then separate disposable 0035.

### 2026-12-29 — Package B · 156 · Restore reconciliation

Use the existing encrypted restore workflow and signed restriction witness. Bind application authority, pending holds and deletion records to the archive. A missing head, divergence or unresolved lifecycle condition blocks reconciliation. Matching evidence is comparison only. All restored databases remain quarantined. Partial. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 166 scheduled recovery and stale fallback.

### 2026-12-29 — Package B · 166 · Scheduled fallback recovery

Slot 2 now precedes the application revocations and three synthetic template removals. Slot 5 follows them. The one-shot supervisor authenticates the restriction head with each publication manifest. Each restore uses its own inventory and requires current independent evidence. Partial. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Final affected Package B regression and management verification.

### 2026-12-29 — Package B · Final affected regression

Submitted Step 152 `897b92a`, Step 156 `430c4d4` and Step 166 `969f928` for management verification. All three remain partial. No approval for Package C. Partial. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Management verification of Package B (152, 156 and 166). Await explicit authorization for any further recovery.

### 2026-12-29 — Package C · 136 · Firmware control cycle

Management accepted Package B `897b92a`, `430c4d4`, `969f928` and regression `7b52f52` as partial. Only Package C is authorized. The ESP-IDF regression entry now runs the existing supervised controller cycle on the private QEMU console. Normal firmware stays pinned and outputs remain inhibited. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 137 controller authentication on the private host boundary.

### 2026-12-29 — Package C · 137 · Controller authentication

Reused the private TLS 1.3 software controller and existing device identity and simulation routes. Only the host manages disposable client credentials, trust, command IDs and TLS connections. QEMU receives no credentials or network adapter. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 138 authenticated command and feedback integration.

### 2026-12-29 — Package C · 138 · Command and feedback integration

The existing disposable controller harness now correlates QEMU feedback to the one-use command and start receipt. The TLS host checks direction, command ID, start ID, link, same socket and monotonic deadline before forwarding. STOP and interrupted travel keep distinct outcomes. The default application and backend APIs are unchanged. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Final affected Package C regression, then management verification.

### 2026-12-29 — Package C · Final affected regression

Submitted Step 136 `da4015a`, Step 137 `e5d8c49` and Step 138 `0adef3e` together for management verification. All three remain partial. No Package D work authorized or started. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Management verification of Package C only. Await separate authorization before further recovery.

### 2026-12-29 — Package D · 139 · Gate movement

Management accepted Package C (`da4015a`, `e5d8c49`, `0adef3e`, regression `5ffd342`) as partial. Only Package D is authorized. The existing native test load supplies endpoints and applies QEMU replies through the same C actuator checks. No second controller or wire contract. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 140 integrated obstacle and invalid-feedback checks.

### 2026-12-29 — Package D · 140 · Obstacle detection

Applied existing obstacle and invalid-feedback cases at the midpoint of offline passage-triggered closing with the native test load and Package C images. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 141 acknowledgement loss and closing recovery.

### 2026-12-29 — Package D · 141 · Safe closing

Injected loss after the second CLOSE acknowledgement commits and before its start transaction, while another authenticated closure is at the midpoint. The existing simulator and firmware contracts remain unchanged. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 142 independent local STOP and release.

### 2026-12-29 — Package D · 142 · Emergency exit

Verified local STOP and the independent release indication against the loaded QEMU cycle without a backend, authorization service or credentials. Corrected the preceding Step 141 start time to the Step 140 push. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 143 connection and simulated power interruption.

### 2026-12-29 — Package D · 143 · Connection and power failure

The same loaded controller bench now restarts the host and QEMU while retaining the stopped synthetic load position. No change to firmware or transport. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Final affected Package D regression and management verification.

### 2026-12-29 — Package D · Final affected regression

Submitted Steps 139 `11265b4`, 140 `eb33fa5`, 141 `b1524d9`, 142 `30bb447` and 143 `2d351fd` for management verification. All five remain partial. No Package E work. Physical acceptance pending. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Management verification of Package D only. Await explicit authorization before further recovery.

### 2026-12-29 — Package E · 160 · Reconcile ordinary environment inventories

Management accepted Package D as partial pending physical tests (139 `11265b4`, 140 `eb33fa5`, 141 `b1524d9`, 142 `30bb447`, 143 `2d351fd`, regression `ddc242f`). Only Package E is authorized. The ordinary descriptor now separates four trust domains and ten custody purposes and rejects disposable roles, cohorts and lifecycle writes. Partial pending independent deployment assurance. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 161 ordinary backend artifact isolation.

### 2026-12-29 — Package E · 161 · Isolate the ordinary backend bundle

Package only ordinary Python modules. Exclude lifecycle platform, barrier, transport and platform approval. Keep the shared revision helper inert. A regular package prevents fallback imports from the checkout and rejects the disposable cohort variable at import. Partial pending independent deployment assurance. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 162 clean 0034 deployment then separate quarantined rollback checks.

### 2026-12-29 — Package E · 162 · Check ordinary deployment and fenced archive rollback

Ordinary PostgreSQL excludes the lifecycle schema and disposable roles. Require no inherited login or verifier on every quarantined restore. Reject cutover worker grants and imported worker OIDs on separate 0035 archives. Partial pending independent deployment assurance. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 164 host HTTPS trust and channel checks.

### 2026-12-29 — Package E · 164 · Verify restricted host HTTPS channels

Bind the existing certificate matrix to the four offline trust labels. Require the live administrator and device listeners to reject each other's trust and return 404 for the other interface's route under correct transport and middleware conditions. Partial pending independent deployment assurance. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Step 165 reconcile custody and missing-provider failures.

### 2026-12-29 — Package E · 165 · Check missing custody and retired material

Require exact agreement between the ten ordinary custody purposes and the isolated policy inventory. Stop actual MFA, contact-open and recognition providers after successful controls. Require closed handles and replacement processes to reject prior material and accept fresh bound controls. Partial pending independent deployment assurance. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Final affected Package E regression.

### 2026-12-29 — Package E · Final affected regression

Submitted Steps 160 `345dd6f`, 161 `84a4b47`, 162 `05259aa`, 164 `8644220` and 165 `e9ea027` together for management verification. All five remain partial. No Package F work. Partial pending independent deployment assurance. Approved progress stays at 147/180 (81.67%), 33 outstanding. Next — Management verification of Package E only. Await separate approval before further recovery.

### 2026-12-29 — Package F · 167 · Monitoring and error reporting

Management accepted Package E as partial pending independent deployment assurance (160 `345dd6f`, 161 `84a4b47`, 162 `05259aa`, 164 `8644220`, 165 `e9ea027`, combined `b3ec41a`). Only Package F is authorized. Report unresolved drains to messaging and restriction discrepancies to recovery operations through the existing bounded monitor. Comparison can clear a reporting incident only. Quarantine persists. Partial pending external acceptance. Approved progress remains 147/180 (81.67%), 33 outstanding. Next — Step 168 affected local verification selection.

### 2026-12-29 — Package F · 168 · Local CI/CD verification

Keep the original ordinary pin. Verify isolated 0035 separately and schedule it only as a disposable archive check. Route recovery dependencies to existing local profiles. A shared integration runner change still selects the broad set. Native selection flags separate dual-target review. Archive checks cannot replace application lifecycle verification. Partial pending external acceptance. Approved progress remains 147/180 (81.67%), 33 outstanding. Next — Step 169 evidence and rollback review.

### 2026-12-29 — Package F · 169 · Production readiness

Refresh [release review](docs/ReleaseReview.md) through `4dde1f1` with Package A–F evidence, residual holds and containment triggers. Reject malformed and unknown gate records. All seven release switches and ordinary lifecycle writes remain off. Partial pending external acceptance. Approved progress remains 147/180 (81.67%), 33 outstanding. Next — Combined affected Package F regression.

### 2026-12-29 — Package F · Combined verification

Submitted Step 167 `4a2181e`, Step 168 `4dde1f1` and Step 169 `39e0b98` with link correction `2ffe186` for management verification. Keep all seven production switches and ordinary lifecycle writes disabled. Preserve independent physical, privacy, security, deployment and operational review. No Package G work. Partial pending external acceptance. Approved progress remains 147/180 (81.67%), 33 outstanding. Next — Management verification of Package F only. Await further authorization.

### 2026-12-29 — Package G · 170 · Repository review and owner checklist

Consolidated Packages A–G and the 33 owner actions in the roadmap. Keep the GitHub governance, redistribution, privacy and university holds. Added only the reviewed lifecycle signature inventory to the private export allowlist. Partial pending external acceptance. Approved progress remains 147/180 (81.67%), 33 outstanding. Next — Step 180 freeze the Step 170 checkpoint and verify two private candidates.

### 2026-12-29 — Package G · 180 · Private delivery candidates

Freeze `2022fea` for two private review candidates. See the [delivery review](docs/DeliveryReview.md) for digests and approval holds. Submit Steps 170 and 180 for management verification only. No distribution, submission, acknowledgement or further recovery authorized. Partial pending external acceptance. Approved progress remains 147/180 (81.67%), 33 outstanding. Next — Management verification of Package G only. Await independent owner and university review.
