# Isolated FaceAccess administration browser

Run `npm ci --ignore-scripts` and `npm run build` in this workspace with Node.js 22.12 or later. The build contains static React assets and uses relative `/admin` requests. The default FastAPI health app continues to use its existing entry point.

Construct `backend.administrator_web.create_administrator_web` with an exact loopback HTTPS origin, the `frontend/dist` directory and the separately authenticated private administrator clients. Use a loopback TLS listener without proxy headers. The browser uses Chromium Web Locks to serialize access to the rotating cookie across pages, and BroadcastChannel to invalidate other pages after a session change. A reload can restore the session from the HttpOnly cookie and a non-secret tab-local organization hint.

Run the [disposable browser acceptance harness](../tests/database/README.md#step-66-isolated-administration-browser-acceptance) to exercise the application with an activated synthetic administrator. Set `FACEACCESS_TEST_BROWSER` to a compatible Chromium executable if it is outside the standard Chrome or Edge installation paths. The test runner pins only the disposable listener certificate and does not retain credentials or browser recordings.

The isolated app can also present authorization statistics, access decisions and gate history when supplied with the existing restricted readers. Browser input uses positive JavaScript-safe integer IDs. Report paging uses the backend cursor and time contracts.

To demonstrate the manual gate console, use the same harness with `-BrowserStep 68`. The fixture explicitly enables the console and provisions restricted facility, manual-command and gate-history clients. Chrome signs in, submits confirmed commands and reads the outcomes after a private simulator worker processes them. The browser cannot invoke simulator methods or control a physical gate. A lost command response stays unknown until an operator explicitly reconciles the original request. The same UUID prevents a second command for an already committed intent.

The People workspace uses the existing restricted user and role clients. Contact fields accept new destinations transiently and display only presence and verification status after a read. After an uncertain mutation, use **Reload affected records** to review the current server state before submitting another change. [Step 69 browser acceptance](../tests/database/README.md#step-69-isolated-people-browser-acceptance)

Facilities uses the restricted Step 48 client for locations, zones and access points. The view displays the configured IANA time zone and distinguishes local activity from eligibility inherited through the hierarchy. Deactivation requires confirmation. [Step 70 browser acceptance](../tests/database/README.md#step-70-isolated-facilities-browser-acceptance)

Entitlements uses the restricted subscription and permission clients plus authorized People and Facilities list APIs. Enter exact prices as decimal strings, absolute bounds with their UTC offsets, and schedule times in the location's local wall time. An uncertain mutation requires an authoritative reload before any new submission. [Step 71 browser acceptance](../tests/database/README.md#step-71-isolated-entitlements-browser-acceptance)

Roles uses the restricted role client and shows the system-role and capability information returned by the server. Custom-role capability edits and deletion require confirmation. Assign users to eligible roles in People. [Step 72 browser acceptance](../tests/database/README.md#step-72-isolated-roles-browser-acceptance)

Devices uses the restricted device client and authorized access-point selector. Give the one-time authorization only to the trusted provisioning handoff. The device uses its own certificate and key with the separate mutual TLS listener. A lost reply requires a device reload before an explicit reissue. [Step 73 browser acceptance](../tests/database/README.md#step-73-isolated-devices-browser-acceptance)
