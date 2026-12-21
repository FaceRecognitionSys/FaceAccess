# FaceAccess — Development Roadmap

**Baseline:** 2026-12-21 — database architecture conditionally approved. See [decisions](docs/DECISIONS.md), [database schema](docs/DatabaseSchema.md) and [progress](PROGRESS.md).

The scope remains FR01–FR34 (including FR32.1–FR32.6) and NFR01–NFR12 in [Requirements.md](docs/Requirements.md). Dates and effort estimates remain to be agreed with the project manager. Each phase is complete when its acceptance criteria have been demonstrated.

| Phase | Deliverables | Acceptance criteria | Status |
|---|---|---|---|
| 1. Requirements and architecture | Requirements, technology choices, initial diagrams, approved 23-table baseline | Decisions recorded, open issues tracked, requirements mapped | In progress, conditional approval |
| 2. Design alignment and development setup | Align diagrams after authorization, verify Python environment, select dependency versions and PostgreSQL/pgvector deployment, establish configuration and test environment | Reproducible setup, no committed secrets, updated diagrams reviewed | Planned |
| 3. Database and security foundation | Implement approved schema and migrations, tenant-aware keys, RLS, constrained provisioning, authentication, sessions, roles, MFA and retention workflows | Cross-tenant isolation, escalation prevention, concurrent token rotation, deletion and restore tests pass | Planned |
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
