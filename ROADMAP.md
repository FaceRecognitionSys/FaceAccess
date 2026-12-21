# FaceAccess — Development Roadmap

**Baseline:** 2026-12-21 — database architecture conditionally approved. See [decisions](docs/DECISIONS.md), [database schema](docs/DatabaseSchema.md) and [progress](PROGRESS.md).

The scope remains FR01–FR34 (including FR32.1–FR32.6) and NFR01–NFR12 in [Requirements.md](docs/Requirements.md). Dates and effort estimates remain to be agreed with the project manager. Each phase is complete when its acceptance criteria have been demonstrated.

## Verified numbered checkpoint

The project manager confirmed Step 41 and 40/180 completed at development commit `9bb62cb` (secure organization provisioning). Step 42, the initial-administrator credential enrollment migration, has since been implemented and tested on a disposable cluster.

| Item | Verified status |
|---|---|
| Latest completed step | **Step 42** (migration 0008) |
| Overall completion | **41 of 180 steps (22.78%)** |
| Next step | **Step 43** (next sequential checkpoint, pending management approval) |
| Next task | Management review of the [O02/O10/O11 proposal](docs/DECISIONS.md#proposed-administrator-authentication-and-activation-o02-o10-o11) and [independent review findings](docs/Step43SecurityReview.md). Resolve original credential binding, authoritative flow state/cancellation, actual identity and verifier isolation, MFA/activation guards, reduced scope and open policy decisions. After approval, implement and test the selected restricted activation increment beginning with migration 0009. |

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

**Pending management approval.** The detailed [O02/O10/O11 proposal](docs/DECISIONS.md#proposed-administrator-authentication-and-activation-o02-o10-o11) and [independent review](docs/Step43SecurityReview.md) record the design, required corrections, proposed simplifications, remaining decisions and acceptance tests. The database enrollment milestone through 0008 is implemented and tested. The following items describe the recommended activation-first increment and downstream work without assigning additional numbered steps. Management must approve any revised scope or infrastructure choice.

| Sequence | Deliverable | Status / acceptance |
|---|---|---|
| Design review | Review current RLS, password enrollment, MFA fields and role boundaries; propose tenant-scoped credential lookup, independently authorized identity proof and MFA activation; independently review the proposal and rerun 0001–0008. | Review documented and baseline regression suite passed. Required corrections and simplified architecture choices pending approval of O02/O10/O11. |
| Restricted database foundation | After approval, prepare migration 0009 and owner bootstrap for the corrected original-password binding, scoped activation lookup/proof, authorization, bound TOTP and atomic initial activation. Recommend preserving existing RLS and selecting one authoritative flow state before implementation. | Pending. Verify exact privileges, 23 application tables, tenant boundary, durable cancellation, replay/counter races, rollback and reruns on disposable PostgreSQL. Proposed infrastructure relation requires separate approval. |
| Application verification and activation | Implement trusted password and TOTP verification, independent platform approval/challenge, encryption/KMS, rate limits and pending flow state; connect to reviewed database routines. | Pending. Verify actual crypto/library behavior, service identities, invalid/expired/replayed proof, audit redaction and fail-closed activation. |
| Administrative sessions and recovery | Review general exact-slug directory lookup if required, then normal password+MFA session/refresh, reauthentication, factor/password replacement, dual-control recovery and revocation flows. | Pending. Demonstrate production MFA across all privileged operations, protected delegation, token/counter replay and last-admin recovery. |

Completion of this design review does not increment the numbered milestone count. Step 43 remains pending until its approved implementation and tests are complete; the original step wording is still unavailable. All existing FR/NFR and production release gates apply.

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
