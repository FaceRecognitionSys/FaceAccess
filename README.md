# Universal Face Recognition and Access Control System

## Project Overview
A configurable face recognition system designed to manage physical access to gyms, hotels, businesses and private facilities.

## Objectives
- Automate identity verification.
- Manage users and access permissions.
- Automatically control doors and gates.
- Prevent unauthorized access.
- Monitor access history.
- Protect personal and biometric data.

## Project Scope
- User management
- Face recognition
- Access plans and subscriptions
- Access permission management
- Automatic gate control
- Administration dashboard
- Access logs and statistics
- Email and WhatsApp notifications

## Project Status
See [PROGRESS.md](PROGRESS.md) for the approved isolated development checkpoint and remaining production requirements.

## Run the isolated FYP application

On Windows, install PowerShell 7, Node.js 22, PostgreSQL 17.12 with pgvector and `btree_gist` available, and Python 3.11.9. Create the dedicated vision environment and provision the two pinned artifacts using the [vision setup](tests/vision/README.md), then install `backend/requirements.txt` in that same environment. The launcher checks the pins and artifact integrity. It builds the frontend from `package-lock.json` and initializes a fresh loopback PostgreSQL cluster for each run.

```powershell
pwsh -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation
```

The defaults use `C:\Program Files\PostgreSQL\17\bin` and the vision environment and model paths in the vision setup. The optional `-PostgresBin`, `-Python`, `-Models` and `-AdministratorPort` parameters override only local executable, artifact and listener locations. No database URL or provider credentials are accepted. Use `-Smoke` for a protected login and startup check that exits and cleans up automatically.

The console prints the administrator, subject, terminal and notification URLs after readiness checks. Open the private reviewer file at the printed location to find the generated synthetic accounts, authenticator seed and browser certificate pins. Use a dedicated Chromium profile with `--ignore-certificate-errors-spki-list` set to the comma-separated pins from that file. These pins apply to the disposable HTTPS listeners and require no system trust-store changes. Use a local authenticator to generate the current six-digit administrator code from the synthetic seed. Relaunch for a fresh set of short-lived certificates when needed.

In the launcher console, `obstacle` and `clear` change the simulator's local sensor state. `inbox` saves the latest synthetic destination-verification code to a private file in the disposable directory. Press Enter to stop and remove the workspace, certificates and credentials. The opt-in profile uses procedural frames, loopback notification sinks and an in-memory gate simulator.
