# FaceAccess — Repository Working Guidance

## Project context

FaceAccess is a multi-tenant physical access-control system using FastAPI, Python, React, PostgreSQL, YuNet, SFace and local gate hardware. Preserve all FR01–FR34 (including notification subrequirements) and NFR01–NFR12 in [docs/Requirements.md](docs/Requirements.md).

Read these documents before making relevant changes:

- [ROADMAP.md](ROADMAP.md) and [PROGRESS.md](PROGRESS.md) for project phase and status.
- [docs/DECISIONS.md](docs/DECISIONS.md) for approved decisions and outstanding questions.
- [docs/DatabaseSchema.md](docs/DatabaseSchema.md) for the 23-table design and enforcement responsibilities.
- [docs/TechStack.md](docs/TechStack.md) for technology choices.

The diagrams are aligned with the approved 23-table schema revision. When diagram alignment is in scope, reconcile them against the database schema and decision register. The project manager approves architectural changes. Follow the user's current task scope and explicit authorization.

## Implementation principles

- Keep the backend modular and reuse existing domain logic. Use clear, maintainable code and explicit data ownership.
- Preserve the 23-table baseline and approved decisions unless a subsequent approved design change supersedes them.
- Use tenant-aware composite foreign keys, `NOT NULL`, uniqueness and appropriate `CHECK` constraints, plus forced RLS and restricted database privileges. Establish transaction-local tenant context through the trusted authentication, device, provisioning and worker paths in the schema.
- Validate current administrative capabilities, prevent self-promotion and delegation beyond authority, and require verified MFA for privileged production operations.
- Store passwords as Argon2id hashes. Use short-lived JWTs and revocable sessions, hashed rotating refresh tokens, secure terminal password fallback and rate limiting.
- Encrypt biometric embeddings in application code as `BYTEA`, with external key management. Use tenant-scoped Python matching. Keep pgvector available with persistent vector search deferred. Enforce consent through transactional revalidation and synchronized withdrawal.
- Use additive access grants and default denial. Deny unverifiable new entry. Local emergency egress, obstacle detection and safe closure remain independent of availability of the backend or database.
- Implement separate access, hardware and administrative audit records. Preserve permitted history during deletion, remove sensitive identifiers according to the approved retention policy, and audit lifecycle operations.
- Deliver notifications asynchronously with tenant-scoped recipient consent, verified destinations, retry limits, deduplication, verified webhooks and opt-out cancellation.
- Keep secrets, signing and encryption keys, real biometrics and raw authentication data outside source control, fixtures and logs. Use synthetic test data and keep configuration values redacted in progress reports.

## Verification and project tracking

- Verify changes through their ordinary entry points. Pay particular attention to tenant isolation, race conditions, privilege escalation, time boundaries, authorization failures, retries and safe hardware behavior.
- When changing design or implementation status, update the relevant design or progress documentation with verified outcomes and outstanding work. Mark untested behavior as pending verification.
- Commits, pushes, external publication and database changes follow the authorization for the current task.
