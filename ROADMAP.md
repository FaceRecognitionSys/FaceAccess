# FaceAccess — Development Roadmap

**Baseline:** 2026-12-21 — database architecture conditionally approved. See [decisions](docs/DECISIONS.md), [database schema](docs/DatabaseSchema.md) and [progress](PROGRESS.md).

The scope remains FR01–FR34 (including FR32.1–FR32.6) and NFR01–NFR12 in [Requirements.md](docs/Requirements.md). Dates and effort estimates remain to be agreed with the project manager. Each phase is complete when its acceptance criteria have been demonstrated.

## Verified numbered checkpoint

The project manager confirmed Step 41 and 40/180 completed at development commit `9bb62cb` (secure organization provisioning). Step 42, the initial-administrator credential enrollment migration, has since been implemented and tested on a disposable cluster.

| Item | Verified status |
|---|---|
| Latest completed step | **Step 42** (migration 0008) |
| Overall completion | **41 of 180 steps (22.78%)** |
| Next step | **Step 43 — Initial Administrator Activation** (development and isolated testing approved; acceptance pending) |
| Next task | Step 43.7 — remaining application and provider acceptance (V01–V08), when authorized. |

The original 180-step roadmap is referenced by the project manager but is absent from the current repository and available Git history. The exact original wording of Steps 42–43 and individual earlier statuses have yet to be recovered. The supplied prior total of 40 plus the tested Step 42 gives 41 completed steps. This phase summary and the verified checkpoint are the current repository record. The next task follows the existing authentication milestone and requires reconciliation with the original Step 43 definition when recovered. Preserve its numbering and evidenced statuses. Do not infer which earlier individual steps are outstanding from the aggregate count.

## Existing phase summary

| Phase | Deliverables | Acceptance criteria | Status |
|---|---|---|---|
| 1. Requirements and architecture | Requirements, technology choices, initial diagrams, approved 23-table baseline | Decisions recorded, open issues tracked, requirements mapped | In progress, conditional approval |
| 2. Design alignment and development setup | Align diagrams after authorization, document tested Python 3.11.9, FastAPI, Uvicorn, PostgreSQL 17.12 and pgvector environment, establish reproducible configuration | Reproducible setup, no committed secrets, updated diagrams reviewed | In progress, initial environment and API tests confirmed |
| 3. Database and security foundation | Implement approved schema and migrations, tenant-aware keys, RLS, constrained provisioning, authentication, sessions, roles, MFA and retention workflows | Cross-tenant isolation, escalation prevention, concurrent token rotation, deletion and restore tests pass | In progress, all 23 tables, forced RLS, organization provisioning and initial password enrollment implemented and tested on disposable PostgreSQL through migration 0008 |
| 4. Management and access control | Users, organizations, locations, zones, devices, plans, subscriptions, permissions, dashboard APIs | FR01–FR14 and FR29–FR31 demonstrated, including expiry and time-zone boundaries | Planned |
| 5. Biometrics and alternative access | YuNet, SFace, encrypted templates, consent lifecycle, tenant-scoped Python matching, secure terminal password flow, liveness | FR15–FR19, FR33–FR34 demonstrated, withdrawal race tests pass, NFR01 and NFR02 measured | Planned |
| 6. Hardware and access history | Simulated gate first, then ESP32 prototype, safe local control, physical event recording and reporting | FR20–FR28 demonstrated, duplicate/stale command handling, offline denial and independent emergency egress validated | Planned |
| 7. Notifications and dashboard | Email and official WhatsApp API, durable queue, opt-in history, signed webhooks, dashboard integration | FR31–FR32.6 demonstrated, tenant isolation, opt-out races, provider failures and retry tests pass | Planned |
| 8. Integration and production readiness | End-to-end tests, security and privacy review, operational runbooks, retention approval, deployment and recovery validation | All FR/NFR acceptance criteria met, administrative MFA enforced, hardware safety signed off, backup/restore and deletion tested | Planned |

## Step 43 design review and delivery sequence

**Architectural direction approved (D15). The detailed specification is conditionally approved for development and isolated testing.** The [independent review](docs/Step43SecurityReview.md) and [finalized implementation specification](docs/Step43ActivationSpecification.md) record the selected activation-first design, exact proposed contracts and resolution of the high findings at design level. The database enrollment milestone through 0008 is implemented and tested. The following items describe the approved activation-first direction and downstream work without assigning additional numbered steps.

| Sequence | Deliverable | Status / acceptance |
|---|---|---|
| Design review and specification | Review the actual RLS, enrollment and role boundaries, rerun 0001–0008, adopt approved reduced direction and finalize the exact original credential binding, private PostgreSQL flow relation, approval/proof isolation, schema and tests. | Review documented, direction approved and detailed implementation conditionally approved for development and isolated testing. |
| Restricted database foundation | Migration 0009 and its separate owner bootstrap preserve existing RLS and add one private flow relation, credential provenance, pending TOTP and atomic activation. | Implemented and exercised on disposable PostgreSQL 17.12. See the [acceptance record](tests/database/README.md#planned-migration-0009-activation-acceptance) for remaining cases. |
| Application verification and activation | Connect the isolated platform, password and MFA workers to the reviewed database routines. Exercise the approved provider contracts and application boundaries. | Worker modules implemented with injected identity, key custody, admission and clock-health dependencies. Protected deployment integrations and outstanding acceptance remain pending. |
| Administrative sessions and recovery | Later general directory/login, password+MFA session/refresh, reauthentication, factor/password replacement, dual-control recovery and revocation flows. | Deferred from activation-first increment. Demonstrate production MFA across all privileged operations, protected delegation, token/counter replay and last-admin recovery. |

Step 43 remains pending until its approved acceptance criteria pass. The project manager supplied the current activation task title. The original 180-step plan is still unavailable. All existing FR/NFR and production release gates apply.

### Step 43 numbered substeps

The Step 43.4 instruction approves subdivision for focused delivery. Substeps are tracked within Step 43 and the roadmap total remains 180. Acceptance IDs refer to the [test checklist](tests/database/README.md#planned-migration-0009-activation-acceptance).

| Substep | Scope | Status |
|---|---|---|
| 43.1 | Design and independent review | Completed. D15 and the detailed specification were approved for development and isolated testing. |
| 43.2 | Migration 0009, role bootstrap and activation workers | Completed within the development implementation scope. |
| 43.3 | Migration lifecycle and privilege baseline (A01, A04) | Completed on disposable PostgreSQL 17.12. Reused A01 lifecycle evidence and completed the remaining A04 service ACL and context checks. |
| 43.4 | Credential schema and constraints (A02) | Completed on disposable PostgreSQL 17.12. |
| 43.5 | Flow schema and referential integrity (A03) | Completed on disposable PostgreSQL 17.12. |
| 43.6 | Remaining database behavior and audit coverage (A05–A13) | Completed on disposable PostgreSQL 17.12 through focused substeps 43.6a–43.6i. |
| 43.7 | Application and provider acceptance (V01–V08) | Partially verified with genuine crypto libraries and synthetic provider fixtures. Protected provider and browser integration remain pending. |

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

The 43.6a–43.6i subdivision preserves all acceptance criteria and the 180-step total. Earlier evidence remains in the [acceptance record](tests/database/README.md#planned-migration-0009-activation-acceptance). Database acceptance A01–A13 is complete. The next unfinished task is the remaining application and provider acceptance in Step 43.7.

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
