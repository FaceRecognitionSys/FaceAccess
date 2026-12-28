# FA-145 · Hardware acceptance matrix · R1

**HOLD · All physical rows pending.** Tabletop only. No approval to procure, assemble, connect, flash, apply energy or deploy. This is a review specification for a qualified team. Use the [FA-144 stage gates](GateAssemblyPlan.md), [commissioning checklist](MiniatureGateCommissioning.md) and [approved scope](DECISIONS.md#steps-141145--proposed-gate-verification-and-commissioning-package). D1/D2 also require separate real transport approval. Resolve applicable local requirements with the responsible reviewers.

## Witnesses and stop rule for every row

E = qualified electrical reviewer, M = qualified mechanical reviewer, S = system security reviewer. Each listed reviewer must be independent of the operator. Plus means all listed. Each has stop authority. A slash in the stage column requires evidence at each applicable stage, from inspection through guarded testing. Separate pre-power and powered observations. Never advance on a partial row for the current stage.

Stop and hold on any failed criterion, unexpected motion, unsafe clearance, missing guarding, loss of egress or cutoff, out-of-limit current, temperature or any abnormal condition. Require safe isolation by the responsible team under the approved procedure. Record condition, time, isolation evidence and disposition. Preserve original failure, affected scope, root cause, correction, changed revision, independent resumption approval and linked retest. No person in a hazard zone or used as a target.

| ID | Step · stage | Required scenario | Instrument or evidence | Pass condition and stop threshold | Witness |
|---|---|---|---|---|---|
| A1 | 134/144 · R1 | Received parts, power-off assembly and connector inspection | B1, E1, continuity record, photo IDs | All exact revisions, polarity and keys match. No shared positive rails, USB load return or unintended paths | E |
| A2 | 134/144 · R1 | Guard, retained arm, hinge, drop envelope and bypass | M1/M2, gauge and caliper, mm | All approved tolerance extremes clear, no exposed pinch area, unobstructed independent bypass | M |
| A3 | 134/144 · R1/R2 | Isolation check, separate supply states and sensor interfaces | Approved isolation method, meter and scope, Ω and V | Reviewed isolation and logic thresholds met, no backfeed or 5 V GPIO exposure | E |
| B1 | 136 · R2 | Cold boot, reset, power loss, brownout and restoration | Synchronized rail and pin traces, V and ms, reset cause | Enable and demand remain inhibited before proof. No unsolicited restart | E |
| B2 | 136 · R2/R3 | Safety task stall, clock fault, reset during travel | Independent timing trace and reset log, ms | Real watchdog independent of application progress, maximum cycle delay and inhibition latency within signed limits, no resumption | E+M |
| C1 | 137 · R2 | Provisioning, key replacement, loss, trusted time and image integrity | Redacted boot and custody attestation, enable trace | Board-specific protected key and verified image required. Untrusted time, missing key or invalid firmware yields zero starts | S |
| C2 | 137 · R2 | Wrong tenant, point or device, expired or revoked certificate and reconnect | TLS and audit correlation with output trace | Zero unauthorized starts, including existing links. No automatic replacement or key disclosure | S |
| D1 | 138/143 · R2 | Authorized isolated link interruption, delay, jitter, drift and reconnection | Synchronized clocks, link trace, ms and ppm | Detection, delay, jitter, drift and reconnect within approved bounds. No stale authority used | S |
| D2 | 138/143 · R2/R3 | Both directions, lost acknowledgement/start/finish, duplicate, reboot and deadline | Redacted decision, command, receipt and output traces | At most one start and correlated outcome per command, persistent replay rejection, explicit unresolved loss, no remote restart | S+M |
| E1 | 139 · R2 | Logic peak across boot, sensor proof and faults | Calibrated current probe, A | USB at most 0.5 A including attached loads and uncertainty, or stricter approved bound | E |
| E2 | 139 · R3/R4 | Both directions, approved fault loads and recovery | Current and voltage traces, temperature logger, A, V and °C | Branch peak including transients ≤1.5 A on separate 5 V 2 A profile. Sustained current, droop, recovery and rise meet stricter qualified limits | E |
| E3 | 139 · R3/R4 | Independent cutoff with failed observation, software or link | Load rail, current, position and auxiliary traces, V, A, ms, degrees | Independent energy removal within limit, feedback failure inhibits, no automatic restart or unsafe drop | E+M |
| F1 | 140/141 · R2/R4 | Mapped non-person targets across sweep, lighting extremes, alignment and blind spots | Spatial grid, lux meter, synchronized position and proof trace, mm, lx and ms | No missed hazard or unprotected zone, no closure on blocked or unproved path | M |
| F2 | 140/141 · R2/R4 | Missing, shorted, stuck, stale or unpowered beam, proof or cutoff loss | Fault fixture and synchronized signal capture, ms | Stop or inhibit within limit, invalid proof latches fault, restoration alone never restarts | E+M |
| F3 | 140/141 · R3/R4 | Passage, travel, no departure, endpoint bounce, contradictory limits, obstruction at arrival and timeout | Position and endpoint trace, mm, degrees and ms | Only proved target within qualified travel limit can complete. No false completion or reversal | M |
| F4 | 140/141 · R4 | Obstruction during closing at approved positions and loads | Force gauge and synchronized displacement trace, N, mm and ms | Detection latency, stopping time, distance, force and remaining clearance all within signed limits. No spontaneous restart | M |
| G1 | 142 · R1/R2/R4 | Controller, service, link and power unavailable individually and together | Independent witness, force gauge, timer, N and ms | Escape route remains usable, release effort and time within approved bounds, no powered motion required | M |
| G2 | 142 · R2/R3/R4 | Local STOP or release against manual demand, override and recovery | Output and motion trace, ms and mm | STOP within limit, cutoff and release independent, no override defeat, deliberate recovery required | E+M |
| H1 | 145 · All | Frozen revision, repetitions, failures and corrective reviews | Signed index of records, calibration and retests | No missing evidence or unresolved failures. All required independent signatures present | E+M+S |

## Measurement protocol and reusable records

1. Freeze the review manifest before testing. Expand each row by stage, direction, position, load, failure mode, environmental extreme, quantity and repetition. Require a unique record ID per observation. No silent omissions or exclusions. Use the [blank index](GateMeasurementRecord.csv) as a master copy. Duplicate rows for all required readings, keep signed originals and secure traces outside Git. H1 covers the final disposition. Review stage evidence before each gate.
2. Preapprove methodology, minimum sampling rate and bandwidth, calibration validity, synchronization error, measurement uncertainty, repeat count and numerical bounds for the actual hardware. No defaults for missing values. The electrical envelopes only constrain candidate selection. The simulated 20, 100, 1,000 and 2,000 ms values are **not** physical limits. Use binary criteria only for qualitative checks.
3. Reference detection latency to the independent stimulus and first proved sensor change. Record time to drive inhibition and actual cessation of motion separately. Measure distance from stimulus to rest, peak force, minimum clearance, maximum delay and excursions. Retain time-aligned raw records. Use the worst repetition with uncertainty included toward the unsafe side. Hold if any uncertainty interval extends outside the approved bounds, even when the average passes.
4. Require valid measurements for every manifest item and repetition at the same frozen configuration. Reject duplicates, placeholders, missing or expired calibration, incompatible units, unverified signers, nonphysical records, pending corrective actions and inconsistent trace IDs. Require documented independent signature verification. A complete dossier only permits a separate management review. It cannot enable hardware or production.

### Manifest cover · copy for each configuration

| Required field | Blank value |
|---|---|
| Manifest ID, revision, date, scope and separately approved stage | |
| Assembly, BOM, drawing and firmware hashes, board and fixture serials | |
| Risk review, method, isolation plan, stop authority and named independent reviewers | |
| Required record IDs, scenarios, units, bounds, repetitions, uncertainty and sampling plan | |
| Reference instruments, calibration certificates, validity dates and clock correlation | |
| Approval references and dated signatures before testing | |

### Disposition · copy for each review

| Required field | Blank value |
|---|---|
| Frozen manifest ID and revision, signed measurement index and trace archive | |
| Expected versus received unique records, worst cases and uncertainty per quantity | |
| Deviations, stop and isolation records, corrective review, revision and retest references | |
| Operator, independent witnesses, signature checks and dates | |
| Decision, scope and separate next-stage authority reference | HOLD |

## Offline dry run

Run `python -B tests/firmware/check_safety_review.py`. This tests synthetic review logic only. Its dimensionless examples and fictitious sign-off markers cannot verify signatures, establish calibration or qualify any real record. No test writes to the index, controls release or communicates with a device.
