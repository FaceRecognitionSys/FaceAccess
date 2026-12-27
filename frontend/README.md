# Isolated FaceAccess administration browser

Run `npm ci --ignore-scripts` and `npm run build` in this workspace with Node.js 22.12 or later. The build contains static React assets and uses relative `/admin` requests. The default FastAPI health app continues to use its existing entry point.

The Step 115 reproducibility check uses Node.js 22.20.0, npm 10.9.3, the committed npm lockfile, TypeScript 5.9.3 and Vite 8.4.6. It runs two offline `npm ci --ignore-scripts --no-audit --no-fund` installs and production builds from separate clean source archives, verifies all four HTML entries, and compares the SHA-256 manifest of every emitted file. No additional React application or routing dependency is used.

Construct `backend.administrator_web.create_administrator_web` with an exact loopback HTTPS origin, the `frontend/dist` directory and the separately authenticated private administrator clients. Use a loopback TLS listener without proxy headers. The browser uses Chromium Web Locks to serialize access to the rotating cookie across pages, and BroadcastChannel to invalidate other pages after a session change. A reload can restore the session from the HttpOnly cookie and a non-secret tab-local organization hint.

Run the [disposable browser acceptance harness](../tests/database/README.md#step-66-isolated-administration-browser-acceptance) to exercise the application with an activated synthetic administrator. Set `FACEACCESS_TEST_BROWSER` to a compatible Chromium executable if it is outside the standard Chrome or Edge installation paths. The test runner pins only the disposable listener certificate and does not retain credentials or browser recordings.

The isolated app can also present authorization statistics, access decisions and gate history when supplied with the existing restricted readers. Browser input uses positive JavaScript-safe integer IDs. Report paging uses the backend cursor and time contracts.

To demonstrate the manual gate console, use the same harness with `-BrowserStep 68`. The fixture explicitly enables the console and provisions restricted facility, manual-command and gate-history clients. Chrome signs in, submits confirmed commands and reads the outcomes after a private simulator worker processes them. The browser cannot invoke simulator methods or control a physical gate. A lost command response stays unknown until an operator explicitly reconciles the original request. The same UUID prevents a second command for an already committed intent.

The People workspace uses the existing restricted user and role clients. Contact fields accept new destinations transiently and display only presence and verification status after a read. After an uncertain mutation, use **Reload affected records** to review the current server state before submitting another change. [Step 69 browser acceptance](../tests/database/README.md#step-69-isolated-people-browser-acceptance)

Facilities uses the restricted Step 48 client for locations, zones and access points. The view displays the configured IANA time zone and distinguishes local activity from eligibility inherited through the hierarchy. Deactivation requires confirmation. [Step 70 browser acceptance](../tests/database/README.md#step-70-isolated-facilities-browser-acceptance)

Entitlements uses the restricted subscription and permission clients plus authorized People and Facilities list APIs. Enter exact prices as decimal strings, absolute bounds with their UTC offsets, and schedule times in the location's local wall time. An uncertain mutation requires an authoritative reload before any new submission. [Step 71 browser acceptance](../tests/database/README.md#step-71-isolated-entitlements-browser-acceptance)

Roles uses the restricted role client and shows the system-role and capability information returned by the server. Custom-role capability edits and deletion require confirmation. Assign users to eligible roles in People. [Step 72 browser acceptance](../tests/database/README.md#step-72-isolated-roles-browser-acceptance)

Devices uses the restricted device client and authorized access-point selector. Give the one-time authorization only to the trusted provisioning handoff. The device uses its own certificate and key with the separate mutual TLS listener. A lost reply requires a device reload before an explicit reissue. [Step 73 browser acceptance](../tests/database/README.md#step-73-isolated-devices-browser-acceptance)

The administrator Biometrics workspace shows authorized consent and template metadata and handles confirmed template removal. To exercise consent or synthetic enrollment, construct `backend.subject_web.create_subject_web` on its own loopback HTTPS origin with the existing independently provisioned synthetic consent and enrollment providers. It serves a separate bundle entry and keeps passwords, sessions and action evidence in memory. Review server policy and confirm each action explicitly. After an uncertain outcome, use authorized administrator metadata and the protected receipt to reconcile before opening a new subject session. [Step 74 browser acceptance](../tests/database/README.md#step-74-isolated-biometrics-browser-acceptance)

The isolated notification subject entry uses independent authentication and synthetic destination delivery. The administrator Notifications view shows bounded delivery history using the restricted history client. [Step 75 evidence](../tests/database/README.md#step-75-notification-preference-and-history-acceptance)

The isolated password fallback uses the subject application with independently provisioned terminal-password clients and a separate loopback terminal entry via `backend.terminal_web.create_terminal_web`. Configure the gateway with the enrolled synthetic terminal's TLS 1.3 client context and the decision-only device listener. The browser displays the resulting access decision and clears the password at submission. A lost response requires an explicit new request and is never resent automatically. [Step 77 evidence](../tests/database/README.md#step-77-terminal-password-browser-acceptance)

An optional enrolled synthetic camera TLS context enables **Check synthetic face access** in the same terminal. The browser sends a single request ID and never opens a camera. The listener uses its verified peer and the existing supervised synthetic recognition pipeline. Password access stays available without consent. Cancellation interrupts the in-flight device connection, and an uncertain response requires operator reconciliation. [Step 78 evidence](../tests/database/README.md#step-78-facial-terminal-acceptance)

Use the repository’s [isolated launcher and reviewer walkthrough](../README.md#run-the-isolated-fyp-application) to run the protected administrator, subject, terminal and notification interfaces together. The `-Verify` mode checks the integrated workflow in local Chromium and reconciles the protected reports with disposable PostgreSQL. [Step 80 evidence](../tests/database/README.md#step-80-integrated-isolated-demonstration)

## Browser operations and authority (Step 117)

The administration entry uses session.ts for same-origin HTTPS POST under `/admin/`, the application header and a session-bound organization. The gateway validates typed bodies, tokens and response models. Live workers check scope and fresh MFA where required. Navigation has no authority. Sign-in uses login, refresh and logout. The probe checks view_audit_logs. Steps 44–55 and 66–75 cover the underlying authorization and mutation contracts.

| Workspace | Existing paths and operations | Required capability |
|---|---|---|
| People | users/{list,get,profile,suspend,reactivate,delete,contact/read,contact/write,create} | manage_users, plus manage_roles to create |
| Roles and assignment | roles/list, roles/{user,create,update,delete,assign} | manage_roles, plus manage_users for all except list |
| Facilities | facilities/{locations,zones,access-points}/{create,list,get,update,deactivate} | manage_locations |
| Devices | devices/{register,list,get,update,authorize-enrollment,retire} | manage_devices |
| Entitlements | access-plans/{create,list,get,update,retire}, subscriptions/{create,list,get,renew,suspend,revoke}, access-permissions/{create,list,get,update,suspend,revoke} | manage_access_plans, manage_subscriptions and manage_access_permissions respectively |
| Biometrics | biometrics/{consents/list,templates/list,templates/remove} | manage_biometrics. Keep enrollment on the independent subject flow |
| Overview and reports | access-statistics/summary, access-history/list, gate-history/{commands,events}/list | view_access_logs |
| Audit and Notifications | audit-history/list (Step 119 UI), notifications/list | view_audit_logs and view_notification_history respectively |
| Simulation | gate-commands/manual | manual_gate_control plus explicit server enablement. Status uses gate history |

Selectors still require their own source permissions, including People, plan and facility lists. The subject origin uses independent per-flow authenticate, view and confirm operations for consent, enrollment and terminal-password. Evidence binds grant/renew/withdraw, template enrollment and password enrollment/revocation. Notification preferences use notifications/{authenticate,read,issue,confirm,change} with a separate session. Terminal check and face routes use the gateway's enrolled mutual TLS devices. No browser-selected tenant applies to these three origins.

Keep errors generic and discard stale reads. A lost mutation response requires reconciliation before a new submission. The console's explicit reconcile uses the same request ID. Use Step 69 for contact privacy, denied and uncertain writes, Step 74 for biometric redaction, Step 77 for password handling and Step 115's extended browser check for session separation.

Step 118 bounds refresh transport at eight seconds. A rejected or interrupted refresh clears local state and requests sign-in. Reuse the Step 66 browser profile for the keyboard, accessible name, field validation, storage, refresh and logout checks.

The Step 119 shell reads the seeded system Administrator projection from roles/list and separately checks probe for audit visibility. This display hint assumes migration 0011's administrator-only sign-in. Missing role data limits navigation to People and independently confirmed audit access. Role-dependent creation and assignment require the role projection. Every read and write still requires live server authorization. Refresh navigation after capability changes by signing in again. Do not reuse this projection for another role.

## Step 120 receptionist boundary

The provisioned Receptionist/Operator has exactly `view_access_logs` (0007). Administrator sign-in binds an activated system Administrator with manage_users, valid credentials and MFA (0010–0011). Live administrative authorization rechecks that binding (0012). A capability alone cannot establish a session. The separate subject, preference and terminal identities cannot supply it.

| Proposed operation | Existing /admin/ routes | Required authority | Receptionist result |
|---|---|---|---|
| Read authorization decisions or statistics | access-history/list, access-statistics/summary | view_access_logs + live administrative session and fresh MFA | Capability present, session unavailable |
| Read simulated activity | gate-history/{commands,events}/list | Same session and view_access_logs | Same block |
| Find a person | users/list, users/get | manage_users | Absent |
| Read audit or delivery history | audit-history/list, notifications/list | view_audit_logs or view_notification_history respectively | Both absent |
| Change users, roles, facilities, devices, entitlements or biometric records | Management routes in the Step 117 matrix | Corresponding management capabilities | All absent |
| Operate the simulator | gate-commands/manual | manual_gate_control and enabled simulation | Absent |

This matrix still applies to administrator routes. Step 120 adds an explicitly enabled, loopback-only `/operator` entry in the existing application. Its only calls are POST login, access-history/list and logout under /operator. Use the migration 0033 disposable BrowserStep 120 fixture. It supplies independent synthetic factors privately. The normal demo and production remain disabled for this feature. No administrator navigation or cookie is used.

The token stays in memory for at most five minutes with no refresh. Use the UTC interval (up to 24 hours), optional point and decision filters and Next page to inspect 50 decisions at a time. Only time, point, method and decision are displayed. These are authorizations, never evidence of movement. After expiry or a denied read, sign in again.

### Organization profile

Use the Administrator shell to edit name and address via /admin/organization/get and /admin/organization/update. Reload after uncertainty. No platform lifecycle actions.

Permission selectors require the matching list authority. The Administrator binding requires manage_users at sign-in. Zone permissions remain readable with manage_access_permissions when plan or zone selectors are unavailable.

Step 127 requires clients to echo the entire access-history next_cursor including binding. Start again after scope change or server restart. The separate operator history retains its original opaque cursor.

Overview displays labeled daily authorization bars and a numeric table from one response. Lengths share the peak day scale. The reporting zone controls date boundaries. Counts do not represent passage.

The isolated simulation launcher now uses migration 0034. A lost terminal reply can follow a committed decision. Reconcile through authorized history before starting a new request. No hardware dispatch.
