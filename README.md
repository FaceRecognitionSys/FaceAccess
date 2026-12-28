# Universal Face Recognition and Access Control System

## Review paths

Evaluators can follow the [installation guide](docs/Installation.md), [role walkthroughs](docs/UserManual.md) and [release limitations](docs/ReleaseReview.md). Developers can start with the [technical index and editable diagrams](docs/TechStack.md#maintainer-guide) and [API catalog](docs/API.md).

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

See the [Windows installation guide](docs/Installation.md) for prerequisites, offline replay, safe cleanup and troubleshooting. Developers can inspect the [HTTP reference](docs/API.md).

On Windows, install PowerShell 7, Node.js 22, PostgreSQL 17.12 with pgvector and `btree_gist` available, and Python 3.11.9. Create the dedicated vision environment and provision the two pinned artifacts using the [vision setup](tests/vision/README.md), then install `backend/requirements.txt` in that same environment. The launcher checks the pins and artifact integrity. It builds the frontend from `package-lock.json` and initializes a fresh loopback PostgreSQL cluster for each run.

```powershell
pwsh -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation
```

The defaults use `C:\Program Files\PostgreSQL\17\bin` and the vision environment and model paths in the vision setup. The optional `-PostgresBin`, `-Python`, `-Models` and `-AdministratorPort` parameters override only local executable, artifact and listener locations. No database URL or provider credentials are accepted. Use `-Smoke` for a protected login and startup check that exits and cleans up automatically.

The console prints the administrator, subject, terminal and notification URLs after readiness checks. Open the private reviewer file at the printed location to find the generated synthetic accounts, authenticator seed and browser certificate pins. Use a dedicated Chromium profile with `--ignore-certificate-errors-spki-list` set to the comma-separated pins from that file. These pins apply to the disposable HTTPS listeners and require no system trust-store changes. Use a local authenticator to generate the current six-digit administrator code from the synthetic seed. Relaunch for a fresh set of short-lived certificates when needed.

In the launcher console, `obstacle` and `clear` change the simulator's local sensor state. `inbox` saves the latest synthetic destination-verification code to a private file in the disposable directory. Press Enter to stop and remove the workspace, certificates and credentials. The opt-in profile uses procedural frames, loopback notification sinks and an in-memory gate simulator.

For role-specific instructions, restrictions and recovery see the [user manual](docs/UserManual.md).

### Reviewer walkthrough

1. Sign in to **Administrator** with the generated organization ID, password and current authenticator code. In **People**, create a sample visitor. In **Entitlements → Zone permissions**, grant the pre-provisioned `reviewer` subject access to **Demo zone**.
2. Open **Subject** in its separate origin and sign in as `reviewer`. Grant face-entry consent explicitly, then open **Synthetic capture** and enroll against the returned consent ID. Use **Access password** to enroll a separate access password for the same subject.
3. To observe asynchronous delivery, sign in to **Notifications** as the subject. Request a destination verification code for Email or WhatsApp. Use `inbox` in the launcher console to locate the private code, then verify the destination and enable access-granted notifications for either or both channels.
4. In **Terminal**, select **Check synthetic face access**. In **Administrator**, review **Access decisions**, **Gate commands**, **Gate events**, and **Notifications**. The grant, controller acknowledgement, simulated opening and notification status are separate records.
5. Withdraw consent in **Subject** and repeat the face check. Verify it offers password fallback. Submit the enrolled access password and confirm the password grant creates an access decision only.
6. Enter `obstacle` in the launcher console. In **Manual gate console**, select **Demo gate**, review and confirm a simulated CLOSE with a valid reason. Check **Gate events** for the obstacle outcome. Press Enter in the launcher to stop the profile.

For the repeatable Chrome walkthrough with an injected local WhatsApp outage and database reconciliation, run `pwsh -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation -Verify` with local Chrome or Edge installed. The test uses the same startup path and removes its disposable environment when finished.

For the separate physical prototype work, see the [attended Windows camera check](docs/WindowsCameraVerification.md), [consent-controlled pilot protocol](docs/PhysicalBiometricPilot.md), and [miniature gate architecture](docs/MiniatureGateArchitecture.md). Keep the synthetic launcher as the default. The real-face pilot needs independent authorization before capture.

For the software-only controller fault matrix and optional mutual TLS integration, run `pwsh -File ./Test-FaceAccessBench.ps1 -Integration`. See the [bench prerequisites](firmware/README.md#step-86-software-bench) and [physical commissioning checklist](docs/MiniatureGateCommissioning.md).
