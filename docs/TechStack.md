# FaceAccess — Technology Stack

## Maintainer guide

The isolated demo runs one modular backend with separate browser origins and restricted worker processes. Start with the [installation guide](Installation.md), [role walkthroughs](UserManual.md) and [API contracts](API.md). [Production remains blocked](ReleaseReview.md). The [release matrix](ReleaseReview.md) is the canonical evidence and residual-risk record for every identifier below. Ranges include both ends. Check the [requirements](Requirements.md) and [decision register](DECISIONS.md) before proposing changes.

### Diagram index

Open a PNG for review and its same-name source for edits. The [Windows renderer](../tests/Verify-Diagrams.ps1) covers the explicit point and shape conventions used in these eight diagrams.

| Question | Review | Edit |
|---|---|---|
| Who may act? | [UseCaseDiagram](UseCaseDiagram.png) | [Source](UseCaseDiagram.drawio) |
| Which domain objects collaborate? | [ClassDiagram](ClassDiagram.png) | [Source](ClassDiagram.drawio) |
| Where are relations and keys enforced? | [ERDiagram](ERDiagram.png) | [Source](ERDiagram.drawio) |
| Where do trust boundaries lie? | [SystemArchitectureDiagram](SystemArchitectureDiagram.png) | [Source](SystemArchitectureDiagram.drawio) |
| When does a request fail closed? | [AccessActivityDiagram](AccessActivityDiagram.png) | [Source](AccessActivityDiagram.drawio) |
| How do decision, movement and delivery differ? | [AccessSequenceDiagram](AccessSequenceDiagram.png) | [Source](AccessSequenceDiagram.drawio) |
| How is an activation flow bound? | [Step43ActivationDatabase](Step43ActivationDatabase.png) | [Source](Step43ActivationDatabase.drawio) |
| Who verifies each proof? | [Step43ActivationSequence](Step43ActivationSequence.png) | [Source](Step43ActivationSequence.drawio) |

### Traceability by subsystem

| Identifiers | Responsibility and implementation | Verification and remaining boundary |
|---|---|---|
| FR01–02, FR05–07, FR29–31, O02, O10–12 | [Administrator gateway](../backend/administrator_auth.py), [operator](../backend/operator_access.py), [activation](Step43ActivationSpecification.md) and [UI](../frontend/src/main.tsx). Separate bearer audiences, live capabilities and independent MFA workers. | [Browser evidence](FrontendEvidence.md) and migrations 0007–0014, 0033–0034. Tenant profile only. Platform lifecycle writes and independent recovery held. |
| FR08–14, FR18, FR21, FR33, O07, O13–14 | [Entitlements](../frontend/src/entitlements.tsx), migrations 0015–0016 and [decision worker](../backend/access_decision.py). Under the tenant lock use current direct or subscribed grants. Deny on missing dependencies. | [Access matrix](Step102AccessControlEvidence.md) and Step 148. Half-open terms, local schedules, expiry and revocation. Production concurrency review remains open. |
| FR03–04, FR15–17, FR19, FR34, NFR01–02, NFR04, O01, O04, O06 | [Enrollment](../backend/facial_enrollment.py), [recognition](../backend/recognition_pipeline.py), separate [matching custody](../backend/recognition_custody.py). No image persistence. | [Vision evidence](../tests/vision/README.md), Steps 152–155. Synthetic results only. [Human pilot](PhysicalBiometricPilot.md) and retention approval outstanding. |
| FR20, FR22–24, NFR09, NFR11, O08 | [Simulator](../backend/gate_simulation.py), [TLS controller](../backend/device_tls.py) and [portable firmware](../firmware/README.md). No physical output. | [Safety matrix](GateSafetyMatrix.md). Native and dual-target emulation cannot certify hardware or independent egress. |
| FR25–28, NFR07, NFR10, O15 | [History](../backend/history_worker.py), [statistics](../backend/access_statistics_api.py), migrations 0021–0022 and 0029. Forced RLS, bounded reads and protected receipts. | [Database evidence](../tests/database/README.md) for 127–128, 149, 155 and 162. Two-tenant load and local grants only. |
| FR32, FR32.1–FR32.6, NFR12, O09 | [Preferences](../backend/notification_preferences.py), [delivery](../backend/notification_delivery.py), migrations 0030–0032. Recheck verified recipients and current opt-in per event and channel. | [Notification matrix](NotificationEvidence.md). Bounded retries, uncertain sends held for reconciliation. Local sinks only. |
| NFR03, NFR05, NFR08, O03, O05 | [Schema](DatabaseSchema.md), [roles](../database/PrivilegeMatrix.md), [migration order](../database/migrations/manifest.json), [release controls](../backend/offline_configuration.py). Restricted roles, encrypted secrets, isolated deployments. | [Review](Step159Review.md) and Steps 160–170. Quarantine until independent reconciliation, operational trust and restore evidence. |
| NFR06 | [Interface design](InterfaceDesign.md) and [role scenarios](UserAcceptance.md). Keyboard focus, bounded projections and explicit recovery. | Automated journeys only. Independent user review pending. |

### Trace two synthetic requests

1. **Face grant.** The subject authenticates separately and confirms consent and enrollment. Migration 0023 checks evidence under lock before saving an authenticated encrypted template and audit receipt. The [terminal proxy](../backend/terminal_web.py) submits a fresh request ID through camera mTLS. The supervised worker checks a fresh turn challenge, obtains an aligned SFace vector and compares at most 1,000 eligible encrypted templates inside recognition custody. In the authorized isolated composition, migrations 0024–0025 recheck the camera, snapshot, winning template, consent and permissions before atomically consuming the attempt and writing access and audit records. Rejected recognition cannot create an entry grant. A configured simulator may add one linked OPEN in the same transaction (0026). Acknowledgement, start and outcome have separate evidence (0028). Read the decision and gate histories independently.
2. **Password after withdrawal.** Withdrawal invalidates affected templates and pending biometric work. The user selects password explicitly. A different terminal certificate binds the [password worker](../backend/terminal_password.py) to the point. Argon2id verification yields a short-lived one-use proof (0019). Migration 0020 consumes it with live account and grant checks. A suspended plan alone denies entry. An independent eligible direct grant can allow it. The browser demo persists the decision and audit without a password OPEN. A rejected proof is distinct from a logged authorization denial.
3. **Downstream work.** The [integrated fixture](../tests/database/local_demo_acceptance.py) reconciles access records with eligible notification jobs and delivery events. Opt-out or lost eligibility can cancel queued work. Provider failure cannot undo the decision. No component infers physical passage from a grant.

### Verification and release path

Use the [launcher](Installation.md) for smoke and the [browser and service profiles](../tests/database/README.md) for scoped regression. Run `pwsh -File Test-FaceAccessBench.ps1` only on a prepared Windows MSVC host for native simulation. For reviewed offline inputs use [the verification pipeline](../Test-LocalVerification.ps1) with full reviewed commit and ancestor hashes. Rehearsal profiles 161–165 check paired packages, TLS database grants, static switching, device certificates and scoped custody. Profiles 166–170 cover encrypted backup, bounded observation, local verification, release blockers and the [delivery checklist](DeliveryReview.md). Roll back only to a compatible trusted candidate. Quarantine uncertain state without replay. Keep all seven switches disabled.

## Selected Technologies

| Component | Technology |
|---|---|
| Frontend | React 19.3.1, TypeScript 5.9.3, Vite 8.4.6 |
| Backend | Python 3.11.9, FastAPI 0.168.3, Uvicorn 0.58.0 |
| Database | PostgreSQL |
| Face Detection | OpenCV, YuNet |
| Face Recognition | SFace |
| Facial Embedding Storage | Application-encrypted PostgreSQL `BYTEA` (authenticated encryption) |
| Facial Similarity Search | Tenant-scoped Python matching with SFace embeddings |
| Vector Extension | pgvector successfully tested with PostgreSQL 17.12; persistent vector search deferred |
| Authentication | JWT, Argon2id, revocable server sessions, hashed rotating refresh tokens; password-based terminal fallback |
| Administrative MFA | Encrypted authenticator-app TOTP with strict replay protection approved for activation-first (D15); isolated implementation tested, production policy and recovery pending |
| Initial activation state | One private PostgreSQL infrastructure relation in migration 0009, retaining all 23 application entities. Development and isolated testing only. |
| Initial activation verifiers | Separate Python workers using pinned argon2-cffi, cryptography AES-256-GCM, PyOTP and Psycopg 3. Production identity, KMS, admission and clock providers remain pending. |
| Camera | Procedural frames by default. Attended webcam verification partial. |
| Gate Controller | Portable C17 core verified with Windows MSVC. Isolated software integration uses the existing Python TLS 1.3 listener and PostgreSQL simulator routines. Dual target builds and emulator checks passed. Physical qualification remains pending. [Controller profiles](../firmware/README.md) |
| Notifications | Local SMTP and WhatsApp-shaped fixtures. External delivery disabled. |
| API Testing | Disposable Python HTTPS and Chromium fixtures |
| Version Control | Git, GitHub |
| Development Environment | Visual Studio Code |

## Architecture

FaceAccess uses a modular monolithic architecture with a centralized backend, REST API and local hardware devices. The React frontend communicates with the FastAPI backend, which manages authentication, facial recognition, access permissions, database operations and notifications.

## Technology Selection Rationale

- **Python:** AI integration and facial recognition processing.
- **FastAPI:** Backend development and REST API endpoints.
- **React, HTML, CSS and JavaScript:** Interactive web interfaces.
- **PostgreSQL:** Relational storage for users, organizations, access plans, permissions and access logs.
- **Encrypted `BYTEA`:** Persist only application-encrypted facial templates; use external key management and decrypt authorized templates for tenant-scoped Python similarity matching. pgvector remains a selected extension, with persistent vector columns and similarity indexes deferred.
- **OpenCV and YuNet:** Image processing and face detection.
- **SFace:** Pretrained facial recognition and embedding generation.
- **JWT and Argon2id:** Short-lived signed access tokens and adaptive password hashing, backed by revocable sessions and refresh-token rotation. Secure, rate-limited terminal password authentication provides a non-biometric alternative. Administrative MFA is required for production; passkeys are postponed.
- **Activation-first security:** The approved direction uses Argon2id, encrypted TOTP, distinct platform/password/MFA verification authorities and transactional PostgreSQL activation state. The [implementation specification](Step43ActivationSpecification.md) proposes separate isolated workloads within the modular architecture and reviewed crypto/KMS/ingress controls. Separate administrator and receptionist login and session flows are implemented. Directory lookup and recovery remain separate holds. No external authoritative flow store is introduced.
- **ESP32:** Controller and sensor simulation with physical dispatch disabled.
- **Git and GitHub:** Source control, collaboration and project documentation.
- **API verification** uses the [offline catalog](API.md) and isolated service tests.
- **Visual Studio Code:** Development environment.

## Development Approach

- Use pretrained facial recognition models rather than training a model from scratch.
- Initially simulate gate operations before integrating physical hardware.
- Keep the system configurable for different organizations and facilities.
- Keep credentials and real biometric data out of the public GitHub repository.
- Test recognition accuracy, access decisions and hardware safety before deployment.

## Step 57 isolated vision baseline

Step 57.1 verified these pins on Python 3.11.9 for Windows x64, including dependency resolution, CPU imports and ONNX loading in a separate local environment. Install only the headless OpenCV wheel in that environment because OpenCV wheels share the `cv2` namespace. Pin the listed package versions and verify platform wheel hashes at setup. [OpenCV release files](https://pypi.org/project/opencv-python-headless/4.13.0.92/#files) [OpenCV dependency metadata](https://github.com/opencv/opencv-python/blob/92/setup.py#L22-L25) [NumPy release files](https://pypi.org/project/numpy/2.2.6/#files)

| Package | Verified pin | SHA-256 for the Windows x64 wheel |
|---|---|---|
| `opencv-python-headless` | `4.13.0.92` | `77a82fe35ddcec0f62c15f2ba8a12ecc2ed4207c17b0902c7a3151ae29f37fb6` |
| `numpy` | `2.2.6` | `e8213002e427c69c45a52bbd94163084025f533a55a59d6f9c5b820774ef3303` |

Pin the two full-precision ONNX files to OpenCV Zoo revision `48b10fa505aeb51fbd127fc60a5c660040e823b7`. The expected byte counts and SHA-256 values come from the upstream Git LFS pointers at that revision. Preserve the model-specific license notices. Training-data provenance and suitability for production use remain subject to review.

| Model file | Bytes | Expected SHA-256 | Upstream records |
|---|---:|---|---|
| `face_detection_yunet_2023mar.onnx` | 232,589 | `8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4` | [YuNet artifact pointer](https://raw.githubusercontent.com/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_detection_yunet/face_detection_yunet_2023mar.onnx) [MIT license](https://github.com/opencv/opencv_zoo/blob/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_detection_yunet/LICENSE) |
| `face_recognition_sface_2021dec.onnx` | 38,696,353 | `0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79` | [SFace artifact pointer](https://raw.githubusercontent.com/opencv/opencv_zoo/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_recognition_sface/face_recognition_sface_2021dec.onnx) [Apache-2.0 license](https://github.com/opencv/opencv_zoo/blob/48b10fa505aeb51fbd127fc60a5c660040e823b7/models/face_recognition_sface/LICENSE) |

Provision actual LFS objects from the pinned revision outside the source tree. Check the full local files against the expected byte counts and hashes before loading them from a trusted read-only directory. Reject pointer text or unexpected bytes. Keep normal inference local without network fetching. Step 57.1 verified the upstream notices, downloaded the full artifacts, matched both local file sizes and checksums, and loaded both models on CPU. [Step 57 implementation design](DECISIONS.md#step-57-implementation-design)

Step 57.2 verified native SFace feature extraction on the same CPU slot and NumPy cosine scoring of bounded tenant-scoped synthetic candidates. The normalized 512-byte little-endian embedding payload fits the existing Step 52 encrypted template contract. The compatibility tests reuse the activation dependencies and encrypt-only fixture custody. This introduces no additional runtime vision dependencies. [Focused vision checks](../tests/vision/README.md#focused-step-572-results)

Step 57.3 verified the isolated synthetic pipeline on the pinned Windows CPU stack. The benchmark records per-stage latency, cold model loading and end-to-end p50 and p95 for 1, 100 and 1,000 templates. The highest warmed end-to-end p95 was 108.428 ms. Production model calibration and deployment capacity remain open. [Consolidated benchmark](../tests/vision/README.md#step-573-consolidated-acceptance-and-cpu-benchmark)

Step 58.1 reuses the pinned vision stack behind a supervised, single-slot capture worker. Its OpenCV local camera adapter is disabled by default. Deterministic synthetic sources exercise the pipeline, failure and cleanup without opening a physical device. Production camera backend qualification and capture validation remain open. [Step 58 implementation design](DECISIONS.md#step-58-implementation-design)

Step 58.2 connects synthetic capture to independent subject verification and a separate capture-only AES-256-GCM sealer over private local channels. The HTTP gateway and PostgreSQL receive no plaintext embeddings. PostgreSQL persists the existing encrypted template format with protected evidence and audit receipts. [Isolated enrollment setup](../database/README.md#isolated-subject-facial-enrollment-0023)

## Notification Integration

- Use one PostgreSQL-backed background notification service. Steps 75–76 add independent verified preferences and local delivery. Steps 103–105 verify tenant-scoped scheduling, reconciliation, SMTP outcomes and signed WhatsApp-shaped callbacks using loopback fixtures only. The access and gate request paths have no provider dependency.
- Use recipient channel/event preferences, opt-in timestamps, approved WhatsApp templates where required, and valid email/phone destinations (phone numbers in E.164 format).
- Verify provider webhook signatures and update delivery status idempotently. Use bounded retries for transient failures, respecting opt-out and provider limits.
- Keep API tokens, sender settings and webhook secrets in environment variables or a secret manager; configure enabled channels and provider settings per organization through deployment configuration for the first release, without committing credentials. Do not transmit biometric data.
- Official WhatsApp documentation: https://developers.facebook.com/documentation/business-messaging/whatsapp/overview/

## Isolated Password Terminal

The terminal browser uses a separate loopback HTTPS composition and a fixed connection to the device listener with mutual TLS 1.3. It reuses the password and decision workers, with independent subject authorization for setup and revocation. [Step 77 acceptance](../tests/database/README.md#step-77-terminal-password-browser-acceptance)

## Step 60 isolated liveness design

The isolated active RGB challenge uses the pinned YuNet five-point landmarks, OpenCV, NumPy and standard-library randomness in the existing supervised capture worker. It requires no additional model, paid service, GPU or depth/IR hardware. Existing model hashes and licenses apply. The private prompt adapter delivers a direction to a procedural fixture after a neutral baseline. This geometry check belongs to isolated development. A passive RGB model remains an option subject to exact weight licensing, provenance, independent evaluation and measured CPU cost. [Step 60 implementation design](DECISIONS.md#step-60-implementation-design)

## Pending Decisions

The isolated administration browser workspace pins React, TypeScript and Vite in `frontend/package-lock.json`. It serves a static build and existing administrator APIs on the same loopback HTTPS origin. Browser acceptance uses Playwright Core and local Chromium with a disposable certificate pin. [Workspace and build](../frontend/README.md)

The activation contract is implemented for isolated testing. Real identity proofing, recovery, key custody, live biometric processing, representative performance and presentation testing, hardware commissioning, provider approval and operating policies remain open. See the [release review](ReleaseReview.md) for independent owners and required evidence.

The isolated notification catalog v1 uses en_US by default and provides fr_FR for both loopback transports. Trusted locale settings are per tenant and use the English fallback for an unsupported locale. French advance reminders use the validated UTC expiry date. Security alert templates have fixed content. Message bodies and variables stay transient; live templates and provider assurance remain O09 production work.

### Step 160 — Production environment configuration

[Offline review](../backend/offline_configuration.py) compares a synthetic in-memory descriptor against repository pins and fixed test values. No secret lookup, deployment path or live assurance. The ordinary 0034 descriptor has 39 logical worker scopes, four separate trust labels (browser, database, device server and client) and ten synthetic custody references including database, TLS and quarantine recovery. Isolated cohort and lifecycle writes must both be false. Counts and reference names apply only to this fixture. Missing pins fail closed. The following evidence and assigned review responsibilities remain pending.

| Responsible reviewer | Required before any future release decision |
|---|---|
| Operations and security | Verify installed versions, model integrity, approved isolated origins, live HTTPS and device mTLS chains, hostname, expiry, renewals, clock, MFA and capacity under representative load. |
| Key custodians | Demonstrate separate signing, MFA, contact, biometric, provider and callback access. Rehearse rotation, revocation, dependency denial and recovery without accepting stale authority. |
| Database and recovery leads | Inspect deployed identity membership, exact grants, forced RLS, pool limits and encrypted connections. Prove O05/O06 restore reconciliation, erasure and recovery objectives before lifting quarantine. |
| On-call operations | Route redacted readiness, dependency, latency, queue age and recovery alerts. Security owns authentication incidents, messaging owns uncertain delivery and safety engineering owns safety faults. Exercise escalation and acknowledgement. |
| Messaging and privacy leads | Verify provider assurance and signed receipts, consent, retention and independently authorized representative biometric validation. |
| Safety engineering and management | Require physical qualification, independent egress and signed release evidence. Keep lifecycle writes blocked under Step 121. No validator result can authorize production. |

Pinned Windows Python 3.11.9 passed four offline unittest methods in 0.174 s. Checked 39 isolated worker scopes and 92 distinct API routines against migration declarations, including separate automatic and manual acknowledgement identities. Rejected 161 individual field substitutions, missing and extra fields, unsafe transport, identity, pool and grant combinations, inline and reused references and malformed switch values. Valid and invalid fixtures returned BLOCKED with no enabled feature or sensitive output.

### Package C · Software controller boundary

The [firmware bench](../firmware/README.md) runs an output-inhibited ESP-IDF regression on the ESP32 and ESP32-C3 QEMU targets. The existing Python controller owns mTLS, command correlation, expiry and protected outcome submission. A private QEMU console carries only simulated samples and results. QEMU networking is disabled. Embedded networking, hardware key custody, sensor timing and powered commissioning remain pending.
