# FaceAccess — Repository Working Guidance

## Project context

FaceAccess is a multi-tenant physical access-control system using FastAPI, Python, React, PostgreSQL, YuNet, SFace and local gate hardware. Preserve all FR01–FR34 (including notification subrequirements) and NFR01–NFR12 in [docs/Requirements.md](docs/Requirements.md).

## GitHub is the single source of truth

Every AI agent must use the FaceAccess GitHub repository, particularly the latest `development` branch, as the authoritative record of project decisions, requirements, plans, implementation, test evidence and progress. All project context necessary for continuity must be recoverable from the committed repository. Never rely on private AI conversation history, session memory or unpublished handover notes for project continuity. Record newly confirmed instructions, decisions and outcomes in the appropriate repository documents, preserving their approval status.

### Before starting any task

1. Read [AGENTS.md](AGENTS.md), [ROADMAP.md](ROADMAP.md), [PROGRESS.md](PROGRESS.md) and [docs/DECISIONS.md](docs/DECISIONS.md) in full. Identify the current checkpoint, exact next task, outstanding decisions and applicable instructions.
2. Check the working tree and branch, fetch the latest `development` reference from GitHub, and review recent commits (for example, `git status --short --branch`, `git fetch origin development` and `git log -5 origin/development --oneline`). Compare the local revision with the remote and account for any divergence or local changes before editing. Preserve other contributors' work. If GitHub is unavailable, record that limitation and the last verified revision.
3. Read the affected requirements and technical documentation before making relevant changes:

   - [docs/Requirements.md](docs/Requirements.md) for functional and non-functional requirements.
   - [docs/DatabaseSchema.md](docs/DatabaseSchema.md) for the 23-table design and enforcement responsibilities.
   - [docs/TechStack.md](docs/TechStack.md) for technology choices.
   - Any other affected technical specifications, diagrams, migration plans, privilege matrices, setup guides and tests.

The diagrams are aligned with the approved 23-table schema revision. When diagram alignment is in scope, reconcile them against the database schema and decision register. The project manager approves architectural changes. Follow the user's current task scope and explicit authorization.

## Execute approved implementation work

After the required review, proceed directly with the approved implementation. For each main step, implement the changes, run risk-based tests, correct defects, rerun affected checks, document the results, commit and push to `development` before starting the next step. Continue through the entire authorized batch without seeking intermediate approval for work already approved. Preserve all security, privacy and safety requirements, explicit task restrictions and final management verification.

If a later step is blocked, finish all independent earlier steps first. Record the exact blocker, evidence and next action, then continue any other independent approved work. Do not stop after inspection unless a concrete blocker prevents all further authorized execution.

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

- Keep the Step 121 lifecycle cutover isolated. The ordinary migration manifest ends at 0034. Run 0035 and its cutover only through the disposable integration harness with synthetic identities and loopback providers. Never infer deployment authorization from rehearsal results or clear an admission using elapsed time alone.
- Verify changes through their ordinary entry points. Pay particular attention to tenant isolation, race conditions, privilege escalation, time boundaries, authorization failures, retries and safe hardware behavior.
- When changing design or implementation status, update the relevant design or progress documentation with verified outcomes and outstanding work. Mark untested behavior as pending verification.
- Document every change to code, architecture, plans, requirements and the roadmap in its corresponding documentation and in the `PROGRESS.md` change log. Record architectural decisions and their approval or unresolved status in `docs/DECISIONS.md`. Requirements and architectural revisions follow project-manager approval.
- Preserve the original 180-step roadmap numbering and existing step identities. Document revisions explicitly with the affected step numbers, reason, approval status and effect on the plan. Preserve prior evidence and milestone history. Where original step definitions or statuses are missing, record the verified checkpoint and the missing information without inventing steps, completions or numbering.
- Use five compatible main steps per package by default following management's final approval of Step 100. The first package is Steps 101–105, followed by 106–110, 111–115 and successive five-step ranges. Obtain joint design approval for each package before implementation. Use a smaller package when dependencies, scope or verification complexity make the default unsuitable, and record the reason. Test, document and commit each main step separately and preserve its distinct evidence and final management approval.
- When an upcoming original roadmap step already has a delivered feature, preserve its number and title. Cite the earlier implementation and evidence, propose only distinct remaining acceptance work, and keep the new checkpoint pending until its own evidence and approval exist.
- If equipment, physical access, participant consent, institutional approval or required privileges block a step, record the blocker at that step's checkpoint. Keep dependent work pending and request operator or management input only where required.
- Apply the same rule to a blocked target toolchain. Keep host and target evidence separate. After recording the partial checkpoint, continue approved host-side work that can be tested independently and leave affected target acceptance pending. Count a step only after its applicable acceptance checks and final management approval.
- For firmware verification, record the exact target, tool versions and execution environment. Distinguish cross-compilation, emulator execution and physical measurements. Verify resumed tool downloads against the pinned vendor manifest and keep tool archives and build images out of Git.
- Preserve separate numbered checkpoints, commits, test evidence and historical numbering, even when independent steps proceed around a physical blocker. Reuse verified evidence and existing fixtures. Submit the whole batch together for final management verification with partial or blocked work identified. Count each main step once after management approves its completion. Preserve the original 180-step denominator.
- When a package shares a test fixture, record each step's focused results before its checkpoint commit. Record the final shared regression run separately so earlier evidence remains attributable to the corresponding commit.
- Calibrate Codex time estimates against actual recent execution times. Management recorded 6 minutes for Steps 90–92 and 2 minutes for the Steps 93–95 design. Compare future work with completed tasks of similar scope, complexity, testing requirements and reasoning mode. Give likely ranges in minutes and mention longer contingencies only for concrete risks. Avoid generic inflated estimates and fixed scaling factors. Record actual elapsed execution times in `PROGRESS.md` for future calibration.
- Update `PROGRESS.md` for every completed task with the completed numbered steps, current overall completion count and denominator, test commands or evidence and observed results, unresolved issues, and the exact next numbered task and its scope. Count only confirmed completions. Record the reason and approval for any change to the denominator. For documentation-only work, record the checks performed and distinguish previously verified test evidence from new results.
- Update all affected technical documentation in the same change set, including specifications, diagrams, migration instructions, privilege matrices and test plans as applicable. Keep the roadmap, requirements, decision register and progress record consistent.
- Track implementation, verification and approval separately. **Implemented** means the relevant work exists in the repository. **Tested** means the stated checks were executed with recorded results. **Approved** means the project manager authorized the decision or deliverable. **Postponed** means work was explicitly deferred, with its reason or revisit condition. **Pending** means work, testing or approval is outstanding. Record partial results and provisional decisions explicitly.
- Before committing, review the intended diff for correctness, test evidence, documentation consistency and sensitive data. Never commit secrets, credentials, signing or encryption keys, authentication material or real biometric data. Use synthetic fixtures and redacted evidence.
- Commit and push completed, tested changes together with their corresponding documentation to `development` by default, subject to any explicit task restrictions. Verify the remote branch contains the commit and report its ID. Do not merge into `main` without explicit authorization.
- Commits, pushes, external publication and database changes follow the authorization for the current task.
