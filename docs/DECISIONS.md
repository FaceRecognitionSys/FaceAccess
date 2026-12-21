# FaceAccess — Architecture Decision Register

**Baseline:** 2026-12-21 | **Status:** Conditionally approved by the project manager

The [requirements](Requirements.md) remain the scope authority. This register records the decisions provided in the conditional approval and design elaborations. [DatabaseSchema.md](DatabaseSchema.md) defines the complete baseline. The six existing diagram pairs have been aligned with this baseline.

## Approved decisions

| ID | Decision | Rationale and implications |
|---|---|---|
| D01 | Retain the 23-table PostgreSQL relational architecture | Covers all existing FR and NFR responsibilities. Adopt PostgreSQL-compatible types and tenant-aware keys. |
| D02 | Application-encrypted facial embeddings in `BYTEA` | Store authenticated ciphertext using external key management. YuNet detects faces and SFace generates embeddings; authorized templates are matched in tenant-scoped Python memory. |
| D03 | Retain pgvector in the target installation; defer persistent vector search | Encrypted vectors cannot be directly compared by conventional similarity operators. No persisted plaintext vector columns or indexes in this baseline. Actual extension installation remains a setup verification task. |
| D04 | Argon2id, JWT, revocable sessions and refresh-token rotation | Separate credentials and sessions, hash refresh tokens, detect reuse and revoke the session. |
| D05 | Secure terminal password alternative | Tenant derives from verified terminal identity. Rate-limit and verify passwords, apply the same access authorization, and keep biometrics optional. Passkeys are deferred. |
| D06 | Administrative MFA before production | Privileged production sessions require verified MFA. Factor and recovery design remain open; see O02. |
| D07 | Composite tenant FKs and RLS | Tenant ownership is explicit. Apply forced RLS and restricted database privileges. Trusted, transaction-local initialization covers authentication, devices, provisioning, workers and maintenance. |
| D08 | Prevent administrative privilege escalation | Authorize every role mutation against effective capabilities, delegation scope and account state. Protect bootstrap roles and audit changes. Revoke affected sessions. |
| D09 | Synchronize consent withdrawal and facial authorization | Use per-user serialization, fresh consent/template checks before grant and dispatch, cancellation of pending face-based entry and cache invalidation. |
| D10 | Controlled deletion and historical preservation | Explicit foreign-key actions and ordered cleanup. Preserve lawful access/audit history with permitted redaction, while removing biometric and authentication material. |
| D11 | Provisional retention periods | Production retention and erasure policy require approval, including backups and consent evidence. |
| D12 | Additive grants, default denial | Direct or plan-derived valid grants authorize entry. Global user suspension blocks all grants. Dates and location time zones are evaluated at the request. |
| D13 | Deny new entry when authorization cannot be verified | Emergency egress and physical safety remain independent of the backend and PostgreSQL. Manual entry is authorized and audited. |
| D14 | Preserve existing functional requirements | FR01–FR34 including FR32.1–FR32.6 remain in scope. NFR01–NFR12 remain acceptance criteria. |

## Baseline design elaborations

These choices make the approved architecture implementable and should be revisited if the corresponding business requirements change.

- One organization per user, one tenant-owned role per user, and multiple devices per access point. Cross-tenant provisioning is a separate restricted service.
- Role capability assignments are scoped by protected delegation rules; role changes and administrative actions are audited.
- Subscription renewals append terms. Same-user, same-plan non-revoked term intervals cannot overlap. Different plans can overlap. Plan permission edits apply to active entitlements and require auditing.
- Validity intervals are start-inclusive and end-exclusive. Null end means indefinite. Recurring daily time windows use a location's IANA time zone and support overnight hours. Expiration is evaluated dynamically.
- Notification preferences are per user, channel and event type. A consent revision binds each asynchronous job to an opt-in period. Tenant channel configuration, routing and provider credentials remain in deployment configuration/secret management.
- A separate gate command lifecycle and gate event history distinguish authorization decisions from physical actuation and safety incidents.
- PostgreSQL-native constraints provide structural integrity. The application owns cross-row business checks, security protocols, timing, encryption, retention orchestration and hardware safety. See the enforcement matrix in [DatabaseSchema.md](DatabaseSchema.md).

## Open decisions

| ID | Question | Current recommendation / acceptance criterion | Needed by |
|---|---|---|---|
| O01 | Liveness and anti-spoofing approach | Select and test a presentation-attack detection approach alongside YuNet/SFace. Define acceptable false acceptance and rejection rates. | Recognition integration |
| O02 | Administrative MFA method, enrollment and recovery | Prefer authenticator-app TOTP as an initial non-passkey method, with protected secrets, replay prevention, secure recovery and audited reset. The schema reserves credential fields for this proposal. Approve before MFA implementation and require MFA in production. | Production (design before authentication implementation) |
| O03 | Production dependency and extension versions | Python 3.11.9, PostgreSQL 17.12, FastAPI, Uvicorn and pgvector were successfully tested. Pin remaining versions and verify production compatibility (including column-list `SET NULL` and `btree_gist`). | Development setup |
| O04 | Model versions, embedding dimensions, thresholds and matching capacity | Validate versioned SFace/YuNet models, normalization, similarity metric, threshold, ambiguity handling and representative tenant workloads against the two-second target. | Recognition integration |
| O05 | Key-management and deployment model | Select approved external key management, per-template or equivalent erasure strategy, TLS, rotation, access restrictions, and secure restore procedures. | Security foundation |
| O06 | Retention, erasure and consent policy | Approve durations, legal/privacy basis, policy versions, withdrawal evidence, exceptions and backup handling. | Production |
| O07 | Subscription business semantics | Confirm calendar-day or elapsed-duration pricing/expiry, renewal rules, and whether plan edits should continue to affect existing subscriptions. Baseline uses absolute intervals and current plan grants. | Access management |
| O08 | Hardware topology, device identity and transport | Finalize ESP32 firmware framework, controller authentication, passive sensor trust, device enrollment/rotation, fault handling, one-point assignment and command expiry. Validate safety and egress with a hardware prototype. | Hardware integration |
| O09 | Notification integration | Choose email provider, WhatsApp business account, approved templates, provider routing, pricing and retry limits. | Notification integration |
| O10 | Authentication operational policy | Migration 0008 validates the initial password Argon2id envelope with provisional 16-byte salt, 32-byte digest, memory 19–256 MiB, iterations 2–10, parallelism 1–8 and a ten-minute approval window. Benchmark and approve the production settings, password policies, session lifetimes, MFA step-up windows, rate limits, identity challenge, resets and terminal usability/accessibility. | Authentication integration |
| O11 | Platform provisioning and delegated administration | Migrations 0007–0008 implement atomic database onboarding with four protected roles, the initial capability grants, independent provisioning approval and authentication password enrollment for the original inactive administrator. Approve final operator grants, platform operator identities and MFA, verified identity challenge and activation, capability hierarchy, lost-response reconciliation, emergency recovery, and protected onboarding evidence lifecycle. | Security foundation |
| O12 | Cross-tenant identity or shared hardware and directional zones | Baseline supports one organization per user, one access point per device and one zone per access point. Evaluate future requirements for shared identity, controllers or separate source/destination zones. | Before scope expansion |
| O13 | Time-zone and daylight-saving business policies | Confirm overnight and repeated/missing local-time behavior. Define how changes to location time zones affect future permissions and reporting. | Access management |
| O14 | Authorization concurrency and command boundary | Migration 0008 established the positive bigint organization-ID advisory lock and tested concurrent initial enrollment. Validate use of the same tenant lock and appropriate user locks for face, password and manual commands, cache invalidation, credential/session revocation, pending cancellation, controller acknowledgment and short-lived commands under races. | Recognition/hardware integration |
| O15 | Schema implementation validation | Diagram alignment is complete. Verify migration DDL, foreign-key actions, negative RLS tests and concurrency on a disposable database before deployment. | Database implementation |

## References

- [PostgreSQL constraints](https://www.postgresql.org/docs/17/ddl-constraints.html), [row security](https://www.postgresql.org/docs/17/ddl-rowsecurity.html), [explicit locking](https://www.postgresql.org/docs/17/explicit-locking.html) and [configuration settings](https://www.postgresql.org/docs/17/functions-admin.html#FUNCTIONS-ADMIN-SET).
- [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html), [Multifactor Authentication](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html) and [Cryptographic Storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).
- [pgvector](https://github.com/pgvector/pgvector) and [OpenCV face detection and recognition](https://docs.opencv.org/4.x/d0/dd4/tutorial_dnn_face.html).
