# System Requirements

## 1. System Actors

- Administrator
- Receptionist / Operator
- Authorized User
- Visitor

## 2. Functional Requirements

### 2.1 User Management
- FR01: Add, edit, delete and search users.
- FR02: Register personal information.
- FR03: Capture and register facial data.
- FR04: Update or delete facial data.

### 2.2 Organization Management
- FR05: Manage organizations and locations.
- FR06: Manage restricted zones.
- FR07: Configure doors and access points.
### 2.3 Access Management
- FR08: Create, edit and delete access plans.
- FR09: Assign access plans to users.
- FR10: Create and renew subscriptions where applicable.
- FR11: Grant, suspend and revoke access permissions.
- FR12: Manage temporary and permanent access.
- FR13: Define authorized zones, dates and hours.
- FR14: Automatically expire access permissions.
### 2.4 Face Recognition
- FR15: Detect faces in real time.
- FR16: Recognize registered users.
- FR17: Detect unknown individuals.
- FR18: Verify access permissions.
- FR19: Detect facial spoofing attempts.

### 2.5 Gate Control
- FR20: Automatically open gates for authorized users.
- FR21: Deny unauthorized access.
- FR22: Automatically close gates after safe passage.
- FR23: Support manual gate control.
- FR24: Detect obstacles and prevent unsafe closure.
### 2.6 Access History
- FR25: Record successful and denied access attempts.
- FR26: Record access dates, times and locations.
- FR27: Search and filter access history.
- FR28: Display access statistics.
### 2.7 Administration
- FR29: Provide secure administrator authentication.
- FR30: Manage administrator and operator permissions.
- FR31: Provide an administration dashboard.
- FR32: Provide access and system notifications through email and WhatsApp.
- FR33: Provide an alternative authentication method.
- FR34: Record biometric consent and support its withdrawal.

### 2.8 Notification Management (FR32 details)
- FR32.1: Notify users of upcoming subscription expiry, expiry and renewal. Allow optional access-result notifications.
- FR32.2: Notify authorized administrators of suspicious access, spoofing and gate faults without exposing biometric information.
- FR32.3: Allow each user to select email, WhatsApp, both or neither by event type; record opt-in and withdrawal for each channel. Recheck preferences and contact validity before sending. Respect organization-level enabled channels and tenant boundaries.
- FR32.4: Use the official WhatsApp Business Cloud API and approved message templates when required; use an email provider via SMTP or an API.
- FR32.5: Queue deliveries asynchronously, track delivery status, retry transient failures with backoff, prevent duplicate sends where possible, and cancel queued messages after opt-out. Provider failures must not block access decisions or gate operation.
- FR32.6: Restrict access to delivery history, store minimal metadata and no facial images or embeddings in messages, and apply retention policies.

## 3. Non-Functional Requirements
- NFR01 — Performance: Target recognition within two seconds under normal conditions.
- NFR02 — Accuracy: Minimize false acceptances and false rejections.
- NFR03 — Security: Encrypt sensitive data and hash passwords.
- NFR04 — Privacy: Protect personal and biometric information.
- NFR05 — Reliability: Handle hardware, software and network failures.
- NFR06 — Usability: Provide a simple and intuitive interface.
- NFR07 — Scalability: Support multiple organizations, users and access points.
- NFR08 — Maintainability: Use modular and documented code.
- NFR09 — Safety: Ensure safe gate operation and emergency exit access.
- NFR10 — Data Isolation: Prevent unauthorized access between organizations.
- NFR11 — Compatibility: Support selected cameras and gate controllers.
- NFR12 — Notification security and reliability: Keep provider credentials outside the repository, verify incoming webhook signatures, use HTTPS, and isolate notification failures from access processing.
