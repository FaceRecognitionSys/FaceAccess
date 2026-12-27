# Step 102 access control evidence

The matrix covers isolated software acceptance. Existing checkpoints are cited as prior evidence. The targeted handoff check is the new Step 102 result. [Acceptance commands](../tests/database/README.md#steps-101105-gate-access-control-and-notification-acceptance)

| Requirements | Step and checkpoint | Criteria covered |
|---|---|---|
| FR15–FR19, FR29, FR33–FR34, NFR03–NFR04, NFR10 | 90 — Identity verification, 14ab7e3 | Both normal routes, verified subject, tenant, point, device and method, incorrect or retired device, stale and replayed attempts, consent-independent password fallback, safe responses and zero commands. |
| FR11–FR13, FR18, FR21, NFR10 | 91 — Access permission verification, ae3080d | Both methods with no, direct, plan and additive grants, partial or complete revocation, foreign tenant and wrong zone, concurrent mutation and receipts. |
| FR10, FR12–FR14, FR18, FR20, FR25 | 92 — Subscription validity verification, f1d9d0f | Exact inclusive start and exclusive end, future, active, expired, suspended and revoked terms, contiguous terms and gaps, independent direct grant and stale or revoked OPEN history. |
| FR13–FR14, FR18, FR21 | 93 — Zone and schedule verification, 89461fa | Both routes, zone and timezone isolation, UTC comparison, precise opening and closing, overnight and all-day windows, DST gap and repeat, correlated history and receipts. |
| FR18, FR21, FR25, FR33–FR34, NFR05 | 94 — Access decision engine, f469ebf | Shared eligibility parity, suspension, inactive facilities, consent and fallback, both permission lock waits, injected audit rollback, dependency failure and recovery. |
| FR18, FR20, FR25–FR27, NFR09 | 95 — Access granted workflow, c9b641c | Both methods through simulated OPEN, acknowledgement, movement receipt, event and protected history, duplicate rejection, expiry and decision-only composition. |
| FR21, FR25–FR27, NFR04, NFR10 | 96 — Access denied workflow, 59a011e | Browser responses for both methods, denied decisions and audit, foreign history rejection, rejected proofs and unavailable dependencies, no unauthorized commands or starts. |
| FR12–FR14, FR18, FR20–FR21 | 97 — Automatic permission expiration, 93886ca | Exact time boundaries and expiry during observed lock waits, both methods, OPEN deadline clipping, independent grants and unchanged stored status or revision. |
| FR18, FR21, FR33–FR34, NFR03 | 98 — Alternative authentication, f0cedab | Explicit fallback on recognition unavailability and withdrawal, parity, credential revocation behind fresh proofs, generic errors, protected history and no automatic switching. |
| FR23, FR25–FR27, FR29–FR30, NFR09–NFR10 | 99 — Manual access control, e059eda | OPEN, CLOSE and STOP, active interruption, expiry, capability and MFA scope, tenant denial, deduplication and protected history. |
| FR25–FR27, NFR04, NFR10 | 100 — Access attempt logging, 4198fb3 | Both methods and outcomes, exact times and location, filters, anonymization, response allowlist, replay, rollback and successful recovery. |
| FR20, FR22–FR24, NFR05, NFR09, NFR11 | 101 — Gate simulation, bc1a192 | Safe closing, obstacle and unknown feedback, STOP, outage and independent simulated egress, stale and replayed commands, fresh recovery, unique observation and protected history. |
| FR11, FR18, FR20–FR21, FR25–FR27, NFR10 | 102 — Access control testing | Permission suspension commits before a waiting simulator acknowledgement. The cancelled OPEN has no start or event. A fresh password grant completes once. Two decisions and commands reconcile with one event. A separately authenticated tenant sees zero records. |

## Pending production and physical validation

| Owner | Revisit condition | Pending checks |
|---|---|---|
| Management and participant protocol owner | Approved protocol, participation and attended pilot | Steps 81–82 outstanding camera and real biometric checks, representative recognition and liveness accuracy, calibration and capacity under NFR01–NFR02. |
| Hardware and safety owner | Approved procurement and separate physical commissioning | Step 83 physical measurements, independent emergency egress and cutoff, obstacle tests and gate dispatch qualification under NFR09 and NFR11. |
| Management and deployment security owner | Separate release approval after validation of external controls | Production biometric authorization, key custody, identity and recovery assurance, retention and operational release gates in the [decision register](DECISIONS.md). |
