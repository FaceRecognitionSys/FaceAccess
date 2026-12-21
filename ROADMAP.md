# FaceAccess — Development Roadmap

**Baseline:** 2026-12-21 — database architecture conditionally approved. See [decisions](docs/DECISIONS.md), [database schema](docs/DatabaseSchema.md) and [progress](PROGRESS.md).

The scope remains FR01–FR34 (including FR32.1–FR32.6) and NFR01–NFR12 in [Requirements.md](docs/Requirements.md). Dates and effort estimates remain to be agreed with the project manager. Each phase is complete when its acceptance criteria have been demonstrated.

## Verified numbered checkpoint

The project manager confirmed the following checkpoint at development commit `9bb62cb` (secure organization provisioning):

| Item | Verified status |
|---|---|
| Latest completed step | **Step 41** |
| Overall completion | **40 of 180 steps (22.22%)** |
| Next step | **Step 42** |
| Next task | Implement and test authentication and secure initial-administrator credential enrollment with narrowly scoped database routines and grants, as recorded in [PROGRESS.md](PROGRESS.md#next-milestone). |

The original 180-step roadmap is referenced by the project manager but is absent from the current repository and available Git history. The exact original wording of Step 42 and the individual statuses of earlier steps have yet to be recovered. The verified total of 40 completed steps is retained independently of the latest completed step number, 41. This phase summary and the supplied checkpoint are the current repository record. Recover the original list when available and preserve its numbering and evidenced statuses. Do not infer which individual steps are outstanding from the aggregate count.

## Existing phase summary

| Phase | Deliverables | Acceptance criteria | Status |
|---|---|---|---|
| 1. Requirements and architecture | Requirements, technology choices, initial diagrams, approved 23-table baseline | Decisions recorded, open issues tracked, requirements mapped | In progress, conditional approval |
| 2. Design alignment and development setup | Align diagrams after authorization, document tested Python 3.11.9, FastAPI, Uvicorn, PostgreSQL 17.12 and pgvector environment, establish reproducible configuration | Reproducible setup, no committed secrets, updated diagrams reviewed | In progress, initial environment and API tests confirmed |
| 3. Database and security foundation | Implement approved schema and migrations, tenant-aware keys, RLS, constrained provisioning, authentication, sessions, roles, MFA and retention workflows | Cross-tenant isolation, escalation prevention, concurrent token rotation, deletion and restore tests pass | In progress, all 23 tables, forced RLS and organization provisioning implemented and tested on disposable PostgreSQL through migration 0007 |
| 4. Management and access control | Users, organizations, locations, zones, devices, plans, subscriptions, permissions, dashboard APIs | FR01–FR14 and FR29–FR31 demonstrated, including expiry and time-zone boundaries | Planned |
| 5. Biometrics and alternative access | YuNet, SFace, encrypted templates, consent lifecycle, tenant-scoped Python matching, secure terminal password flow, liveness | FR15–FR19, FR33–FR34 demonstrated, withdrawal race tests pass, NFR01 and NFR02 measured | Planned |
| 6. Hardware and access history | Simulated gate first, then ESP32 prototype, safe local control, physical event recording and reporting | FR20–FR28 demonstrated, duplicate/stale command handling, offline denial and independent emergency egress validated | Planned |
| 7. Notifications and dashboard | Email and official WhatsApp API, durable queue, opt-in history, signed webhooks, dashboard integration | FR31–FR32.6 demonstrated, tenant isolation, opt-out races, provider failures and retry tests pass | Planned |
| 8. Integration and production readiness | End-to-end tests, security and privacy review, operational runbooks, retention approval, deployment and recovery validation | All FR/NFR acceptance criteria met, administrative MFA enforced, hardware safety signed off, backup/restore and deletion tested | Planned |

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
