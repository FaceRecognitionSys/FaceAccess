# FaceAccess HTTP reference

Start with the [operation catalog](Operations.md). Look up **service + method + path** together. Each row gives a body limit in bytes, input model, example and success contract. Search the dictionary by qualified model name. Examples are independent synthetic shape tests. Supply fresh IDs, live revisions and authorized transient values for real requests within an approved isolated fixture. Never paste actual credentials into documentation or logs.

## Which service is listening?

The [demo launcher](../README.md) prints four different browser origins. Their index HTML, configuration flags and static assets are loopback resources. For an asset substitute a file named in the active entry HTML, for example the referenced JS path under `/assets/`. GET has no body. HEAD returns headers only. The catalog shows the union of installed features when all optional clients are supplied. Absent services omit their routes. Check configuration before offering actions. Operator mode needs explicit enablement. Activation, device and local receipt apps are separate compositions. The [baseline app](../backend/main.py) only serves the service marker and FastAPI's standard schema and help resources. Its schema cannot describe the protected apps.

For browser JSON calls use HTTPS, exact listener Host and Origin, no query string, POST, a single `Content-Type: application/json` and `X-FaceAccess-Activation: 1`. These checks also protect the dedicated activation browser. Keep sessions on their issuing origin. Never use a query parameter for secrets. Private worker IPC, custody calls and controller diagnostics are internal interfaces.

## Authority and effects

| Surface | Caller, checks and resulting state |
|---|---|
| Activation | Independent appointment verification precedes this interface. Enroll establishes the original password once. Redeem consumes the challenge and issues a Secure HttpOnly Strict activation cookie for up to 600 s. Password proof rotates it for up to 300 s. Setup returns a private one-time PNG. Verification consumes a fresh TOTP, clears the cookie and activates without login. See [activation contract](Step43ActivationSpecification.md). |
| Admin login, refresh, logout and probe | Password and current TOTP issue a memory-only bearer JWT lasting at most 300 s. Refresh uses the Secure HttpOnly Strict refresh cookie, rotates it and detects family replay. Logout clears it and requests revocation. Probe requires a live bearer binding. A probe success conveys no general management rights. |
| Operator | Optional receptionist password and MFA login issues a separate token for at most five minutes. No refresh. Use its bearer with the bound organization for logout and restricted access history only. Requires live receptionist authority and `view_access_logs`. At most 24 hours and 50 rows. Next cursor is an opaque string valid up to 300 s in the same scope. |
| Subject | Authenticate separately for consent, enrollment or terminal-password actions without an Authorization header. Use the resulting subject bearer to view the exact intended action and confirm its fresh challenge explicitly. Present the bound one-use evidence to the matching action route. Grant, renew or withdraw consent, enroll a synthetic template, or enroll or revoke an independent terminal password. Withdrawal invalidates matching templates and affected pending work. |
| Notifications | Independent subject authentication then bearer. Read event eligibility, channel availability, destination verification and consent revisions. Issue a channel challenge and confirm in the same session. Change requires current revision and policy. Enabling needs a verified eligible destination. Opt-out cancels pending work. Email and WhatsApp are independent. |
| Terminal | No Authorization header. The proxy supplies its own terminal or camera identity. Check verifies a password then consumes its proof for a decision only. Face uses a fresh UUIDv4 request, synthetic challenge and current gallery within five seconds. A configured simulator may create an OPEN. Both display only a result. No silent fallback. |
| Device | TLS 1.3 client certificate required. Use POST JSON without query. Enrollment consumes a fingerprint-bound single-use secret. Identity checks the current binding. Terminal password verification returns a private expiring attempt. Authorization consumes it with the same request and device. Camera face requests carry only a UUIDv4. Simulator start and finish require the assigned controller and valid command or start receipt. No physical dispatch. |
| Receipt | Loopback fixture only. Substitute the configured route slug in the path. No query. Use one `X-Hub-Signature-256` containing `sha256=` and the hex HMAC-SHA256 of the exact raw body under the route key. The route binds organization and channel. Correlation is 64 lowercase hex characters. Message and event identifiers use 1–255 restricted ASCII characters. Status is ACCEPTED, SENT, DELIVERED, READ, FAILED or BOUNCED. Recording deduplicates events. |

## Administrator operations

Use `Authorization: Bearer <memory-only-token>`. The organization in the body must match the token and live session. Server-side policy determines the target within that tenant. Session validity, target eligibility, hierarchy and MFA freshness apply independently of capability. Expect fresh MFA within five minutes for sensitive work. Refresh does not refresh MFA. Review the [privilege matrix](../database/PrivilegeMatrix.md) and [database contracts](DatabaseSchema.md) for operation-specific restrictions.

| Path group under /admin | Required scope and effects |
|---|---|
| organization | Live administrator and fresh MFA. Get profile or edit name and address with expected revision. No platform lifecycle interface. |
| roles | List with manage_roles. Target lookup and changes also require manage_users. No self-promotion, system role edits or excessive delegation. Assignment and changes revoke affected session families. |
| users | manage_users, plus manage_roles for creation with assignment. Search and read permitted profiles. Update with current revision. Contact read projects verification metadata. Null write removes the destination. Suspend, reactivate or soft-delete eligible accounts only. |
| facilities | manage_locations. Create, inspect, edit or deactivate the location, zone and point hierarchy. Respect active parents and dependencies. |
| access-plans, subscriptions | manage_access_plans or manage_subscriptions respectively. Preserve exact decimal prices. Assign or renew nonoverlapping terms, suspend or revoke. Retirement preserves history. |
| access-permissions | manage_access_permissions. Exactly one user or plan. Intervals include start and exclude end. Paired local times allow overnight windows. Independent grants remain additive. |
| devices | manage_devices. Immutable point and type, revision checks, one-time enrollment authorization, terminal retirement and revocation. |
| biometrics | manage_biometrics. Read metadata, remove by revision or enroll a named synthetic fixture under consent. No real face upload, template retrieval or proxy consent. |
| access-history, access-statistics, gate-history | view_access_logs. Separate authorization, simulated command and event projections. History uses bounded half-open windows and opaque continuation data. Statistics use at most 31 local dates with zero filling. |
| audit-history, notifications | view_audit_logs and view_notification_history respectively. Independent filtered read receipts. |
| gate-commands | manual_gate_control and recent MFA. OPEN requires AUTHORIZED_VISITOR or SERVICE_ACCESS, CLOSE requires SECURE_AREA or END_OF_SERVICE, STOP requires UNEXPECTED_MOVEMENT or OPERATOR_SAFETY_CHECK. Two-second maximum lifetime. Creation does not establish movement. |

## Failure and retry rules

Use returned cursors unchanged with the same tenant, session and filters. Keep timestamps timezone-aware. Lists and reads may create protected audit receipts. Submit mutations once with fresh request identifiers and returned revisions. A stale decision, credential, consent or command cannot be reused. On an uncertain response refresh the relevant authorized projection and reconcile before another deliberate action. Never retry a command, provider handoff or proof automatically.

A successful decision can contain `{"result":"DENIED"}`. By contrast, protected browser failures typically return `{"status":"denied"}`. Receipt failures can have empty bodies. Expect 403 for invalid authority, origin, replay or rejected state, 413 for size limits, 422 for invalid typed bodies, 429 for admission limits and 503 for unavailable dependencies. Activation, login and some legacy operations fold validation into 403. Oversized face requests use 422. Capture refusal can include a bounded capture code. Unmounted routes may be rejected by middleware or return 404. TLS failures can precede HTTP. Do not infer user existence from errors.

## Verification

Run `tests/database/api_reference.py` with the repository on PYTHONPATH in the pinned environment. It constructs offline apps with inert dependencies and temporary static placeholders, enumerates nested and dynamic routes, validates example bodies and compares the entire reference. Use `--write` only to regenerate after reviewing contracts. Schema validation cannot prove business authorization. Reuse [database and HTTPS evidence](../tests/database/README.md) for activation handoff and denial (43), authentication and revocation (44, 120, 150), tenant and model refusals (149, 151), subject consent and proof replay (52, 53, 58), terminal failures (130), device trust and substitution (137, 164), callback authentication and opt-out (105–107), and origin isolation and static errors (115, 163).
