# FaceAccess — Technology Stack

## Selected Technologies

| Component | Technology |
|---|---|
| Frontend | React, HTML, CSS, JavaScript |
| Backend | Python, FastAPI |
| Database | PostgreSQL |
| Face Detection | OpenCV, YuNet |
| Face Recognition | SFace |
| Facial Embedding Storage | pgvector |
| Authentication | JWT, Argon2 |
| Camera | Webcam |
| Gate Controller | ESP32 (C/C++ with Arduino framework, proposed) |
| Notifications | Email |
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
- **pgvector:** Storage and similarity search of facial embeddings.
- **OpenCV and YuNet:** Image processing and face detection.
- **SFace:** Pretrained facial recognition and embedding generation.
- **JWT and Argon2:** Token-based authentication and password hashing, respectively.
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

## Pending Decisions

The anti-spoofing solution, email provider, exact hardware configuration and dependency versions remain to be selected. The proposed ESP32 programming framework may be revised during hardware prototyping.
