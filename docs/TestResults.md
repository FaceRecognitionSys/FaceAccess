# FaceAccess evaluation record

**Scope • 28 December 2026 • development f0c8962.** The [52 requirements](Requirements.md) and decisions O01–O15 have a single results register in the [release matrix](ReleaseReview.md). Read each identifier with its gate owner, numbered source, observed result, remaining acceptance condition and rollback trigger. The [technical index](TechStack.md#traceability-by-subsystem) supplies implementation paths. The [change log](../PROGRESS.md) supplies run revisions, execution dates where recorded, commands and corrections. Missing dates and raw samples remain unknown. A reused run counts once, even when it supports several requirements.

## Recognition latency

Reported complete-request p95 in milliseconds. Each serial group used one CPU inference slot, one OpenCV thread, ten warm-ups and 100 timed trials. Rows are different measurement boundaries. Warmed percentiles exclude cold readiness. See [vision protocol, environment and stage tables](../tests/vision/README.md).

| Checkpoint | 1 template | 100 | 1,000 | Interpretation |
|---|---:|---:|---:|---|
| 57 · 7a25c8c | 108.428 | 94.053 | 106.034 | In-process synthetic pipeline, no encrypted retrieval |
| 59 · 4113472 | 2229.572 | 2377.298 | 2586.842 | Encrypted retrieval with per-attempt model load. Failed all three 2,000 ms comparisons |
| 59 · 4f08c9e | 401.892 | 345.291 | 489.273 | Supervised ready worker. All 300 timed attempts matched |
| 60 · 359b6b5 | 803.404 | 761.921 | 1235.847 | Synthetic randomized turn challenge. All 300 timed attempts matched |

At 1,000 templates the measured p95 fell by 2,097.569 ms between the Step 59 runs. The later challenge-enabled run was 746.574 ms above the optimized run. These are differences of reported percentiles, not paired estimates of per-request costs. The optimized worker's slowest cold readiness was 7,741.600 ms at 100 templates. Step 60 readiness at 1,000 was 3,843.705 ms. Model preparation and certificate or worker recovery must be assessed separately from admission.

**Mixed profile · Step 155 · 3d2860c.** The [load record](../tests/database/README.md#step-155--performance-and-load-testing) reports 100/100 timed matches against 1,000 encrypted templates for one synthetic subject. Warmed p50 / p95 / max were 629.920 / 1,071.045 / 1,388.541 ms. Headroom at p95 was 928.955 ms. Throughput was 100 ÷ 66.919 = 1.494 attempts/s. A separate overlap produced one match and one BUSY. The four-client history p95 was 574.793 ms. Local delivery finished 100 jobs in 62.511 s (1.600/s), including retry waits. The test excludes human response and browser rendering. Timing summaries are aggregate-only. Original per-attempt order statistics cannot be reconstructed from these tables.

## Evidence by failure boundary

| Reused evidence | Expected control and observed result | Remaining limitation |
|---|---|---|
| [Synthetic integration](../tests/database/README.md) · 147–151 · 72b760f, eee734e, 3446d8a, 0088fda, 675b8b4 | Rollback preserved atomic history. Tenant substitutions, replay and privilege misuse were rejected. MFA and revocation applied across session changes. The scripted journey reconciled three decisions, one simulated opening and two local emails. | Isolated identities and loopback trust only. Step 121 exclusive delivery and proof fencing still incomplete |
| [Consent and matching](../tests/vision/README.md) · 152–154 · 75798b5, 1f63330, 6e368d5 | Withdrawal blocked matching, synthetic threshold and ambiguity accounting passed, failed challenges stopped before matching. Expiry can leave ciphertext. | Privacy and evaluation reviewers need erasure evidence, representative accuracy and presentation tests. No human error rates inferred |
| [Delivery](NotificationEvidence.md) · 103–113, 129 | Local channel selection, opt-out, deduplication, retries and uncertain outcomes tested. Access remained independent of local provider outage. | Operations must qualify providers and signed live receipts |
| [Native and emulated](../firmware/README.md) · 157 · 06e515c | Native C17, ESP32 and C3 QEMU each repeated 1,000 cycles twice with matching 793197d5 trace digests, 36 fault traces and 36 controls. An early reset in the test was corrected to wait for fresh clear proof. | No physical cycles or force measurements. Independent safety witnesses required |
| [Physical camera](WindowsCameraVerification.md) · 81 · 1418215 | Prior attended blank-target capture accepted. No additional physical testing here. | Preview, shared access, permission recovery and privileged device checks pending |
| [Browser tasks](UserAcceptance.md) · 158 · 7efc3a0 | A1–T2 automated cases covered four roles, denied writes and read recovery. Browser closure resets recorded. | Independent users have not signed the task sheets |
| [Operations](ReleaseReview.md) · 156, 160–170 | Old snapshot exposed ten stale categories and stayed quarantined. Step 166 restored a reconciled synthetic copy. Step 167 counted 64 buffered and 936 dropped observations. Step 169 rejected 40 invalid review cases. | Independent recovery, operational monitoring, advisory data, release and owner assurance missing |
| [Documentation](DeliveryReview.md) · 171–175 · 28094c6 | A session-dependent PNG mismatch led to outlined export labels. All eight pairs reproduced in both Windows contexts. | Native editor fidelity and blank-machine provisioning unverified |

The [recovery roadmap](../ROADMAP.md#recovery-roadmap) retains ownership dependencies. Production is blocked. All seven release switches remain disabled. No claim of external validation follows from passing offline tests.
