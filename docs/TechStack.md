# FaceAccess — Technology Stack

## Selected Technologies

| Component | Technology |
|---|---|
| Frontend | React, HTML, CSS, JavaScript |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| Face Detection | OpenCV, YuNet |
| Face Recognition | SFace |
| Facial Embedding Storage | Application-encrypted PostgreSQL `BYTEA` (authenticated encryption) |
| Facial Similarity Search | Tenant-scoped Python matching with SFace embeddings |
| Vector Extension | pgvector successfully tested with PostgreSQL 17.12; persistent vector search deferred |
| Authentication | JWT, Argon2id, revocable server sessions, hashed rotating refresh tokens; password-based terminal fallback |
| Administrative MFA | Encrypted authenticator-app TOTP with strict replay protection approved for activation-first (D15); detailed implementation and production settings pending; recovery deferred |
| Initial activation state | One private PostgreSQL infrastructure relation in migration 0009, retaining all 23 application entities. Development and isolated testing only. |
| Initial activation verifiers | Separate Python workers using pinned argon2-cffi, cryptography AES-256-GCM, PyOTP and Psycopg 3. Production identity, KMS, admission and clock providers remain pending. |
| Camera | Webcam |
| Gate Controller | Portable C17 core verified with Windows MSVC. Isolated software integration uses the existing Python TLS 1.3 listener and PostgreSQL simulator routines. ESP32 board and toolchain validation remain subject to physical bench approval. [Controller profiles](../firmware/README.md) |
| Notifications | Email (SMTP or transactional API), Meta WhatsApp Business Cloud API |
| API Testing | Postman |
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
- **Activation-first security:** The approved direction uses Argon2id, encrypted TOTP, distinct platform/password/MFA verification authorities and transactional PostgreSQL activation state. The [implementation specification](Step43ActivationSpecification.md) proposes separate isolated workloads within the modular architecture and reviewed crypto/KMS/ingress controls. General login, directory lookup, session issuance and recovery are deferred. No external authoritative flow store is introduced.
- **ESP32:** Physical gate control and sensor integration.
- **Git and GitHub:** Source control, collaboration and project documentation.
- **Postman:** REST API testing.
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

Production anti-spoofing validation and solution approval, TOTP compatibility/production policies and recovery process, MFA key provider, identity proofing provider/channel, ingress limiting, email provider, WhatsApp business account/number and approved templates, exact hardware configuration and dependency versions remain to be selected or approved. The activation-first architecture is approved; the exact implementation specification, tested production settings and verification are pending. WhatsApp provider charges may apply. The proposed ESP32 programming framework may be revised during hardware prototyping. See [DECISIONS.md](DECISIONS.md) and [DatabaseSchema.md](DatabaseSchema.md) for the approved database baseline, outstanding decisions and security enforcement responsibilities.

The isolated notification catalog v1 uses en_US by default and provides fr_FR for both loopback transports. Trusted locale settings are per tenant and use the English fallback for an unsupported locale. French advance reminders use the validated UTC expiry date. Security alert templates have fixed content. Message bodies and variables stay transient; live templates and provider assurance remain O09 production work.

### Step 160 — Production environment configuration

[Offline review](../backend/offline_configuration.py) compares a synthetic in-memory descriptor against repository pins and fixed test values. No secret lookup, deployment path or live assurance. Counts and reference names apply only to this fixture. Missing pins fail closed. The following evidence and assigned review responsibilities remain pending.

| Responsible reviewer | Required before any future release decision |
|---|---|
| Operations and security | Verify installed versions, model integrity, approved isolated origins, live HTTPS and device mTLS chains, hostname, expiry, renewals, clock, MFA and capacity under representative load. |
| Key custodians | Demonstrate separate signing, MFA, contact, biometric, provider and callback access. Rehearse rotation, revocation, dependency denial and recovery without accepting stale authority. |
| Database and recovery leads | Inspect deployed identity membership, exact grants, forced RLS, pool limits and encrypted connections. Prove O05/O06 restore reconciliation, erasure and recovery objectives before lifting quarantine. |
| On-call operations | Route redacted readiness, dependency, latency, queue age and recovery alerts. Security owns authentication incidents, messaging owns uncertain delivery and safety engineering owns safety faults. Exercise escalation and acknowledgement. |
| Messaging and privacy leads | Verify provider assurance and signed receipts, consent, retention and independently authorized representative biometric validation. |
| Safety engineering and management | Require physical qualification, independent egress and signed release evidence. Keep lifecycle writes blocked under Step 121. No validator result can authorize production. |

Pinned Windows Python 3.11.9 passed four offline unittest methods in 0.174 s. Checked 39 isolated worker scopes and 92 distinct API routines against migration declarations, including separate automatic and manual acknowledgement identities. Rejected 161 individual field substitutions, missing and extra fields, unsafe transport, identity, pool and grant combinations, inline and reused references and malformed switch values. Valid and invalid fixtures returned BLOCKED with no enabled feature or sensitive output.
