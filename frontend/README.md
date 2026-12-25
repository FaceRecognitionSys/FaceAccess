# Isolated FaceAccess administration browser

Run `npm ci --ignore-scripts` and `npm run build` in this workspace with Node.js 22.12 or later. The build contains static React assets and uses relative `/admin` requests. The default FastAPI health app continues to use its existing entry point.

Construct `backend.administrator_web.create_administrator_web` with an exact loopback HTTPS origin, the `frontend/dist` directory and the separately authenticated private administrator clients. Use a loopback TLS listener without proxy headers. The browser uses Chromium Web Locks to serialize access to the rotating cookie across pages, and BroadcastChannel to invalidate other pages after a session change. A reload can restore the session from the HttpOnly cookie and a non-secret tab-local organization hint.

Run the [disposable browser acceptance harness](../tests/database/README.md#step-66-isolated-administration-browser-acceptance) to exercise the application with an activated synthetic administrator. Set `FACEACCESS_TEST_BROWSER` to a compatible Chromium executable if it is outside the standard Chrome or Edge installation paths. The test runner pins only the disposable listener certificate and does not retain credentials or browser recordings.
