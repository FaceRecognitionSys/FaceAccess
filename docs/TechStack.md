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
| Vector Extension | pgvector retained in the target PostgreSQL installation (installation verification pending); persistent vector search deferred |
| Authentication | JWT, Argon2id, revocable server sessions, hashed rotating refresh tokens; password-based terminal fallback |
| Administrative MFA | Required before production deployment; method and recovery process pending |
| Camera | Webcam |
| Gate Controller | ESP32 (C/C++ with Arduino framework, proposed) |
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

## Notification Integration

- Use one notification service with email and WhatsApp delivery adapters. A PostgreSQL-backed job table and background worker are proposed for durable asynchronous processing; the worker must not block physical access decisions.
- Use recipient channel/event preferences, opt-in timestamps, approved WhatsApp templates where required, and valid email/phone destinations (phone numbers in E.164 format).
- Verify provider webhook signatures and update delivery status idempotently. Use bounded retries for transient failures, respecting opt-out and provider limits.
- Keep API tokens, sender settings and webhook secrets in environment variables or a secret manager; configure enabled channels and provider settings per organization through deployment configuration for the first release, without committing credentials. Do not transmit biometric data.
- Official WhatsApp documentation: https://developers.facebook.com/documentation/business-messaging/whatsapp/overview/

## Pending Decisions

The anti-spoofing solution, administrative MFA method and recovery process, email provider, WhatsApp business account/number and approved templates, exact hardware configuration and dependency versions remain to be selected. WhatsApp provider charges may apply. The proposed ESP32 programming framework may be revised during hardware prototyping. See [DECISIONS.md](DECISIONS.md) and [DatabaseSchema.md](DatabaseSchema.md) for the approved database baseline, outstanding decisions and security enforcement responsibilities.
