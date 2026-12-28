# Step 133 browser requirements and evidence

All evidence concerns synthetic HTTPS compositions. The profile numbers below select scenarios in [the browser harness](../frontend/tests/browser.mjs) and [its disposable fixtures](../tests/database/administrator_web_acceptance.py). Reused results come from the linked [test record](../tests/database/README.md) and the indicated commits. A workspace name identifies in-memory navigation at the administration root. Other roots use distinct origins. Server checks remain authoritative even when controls are hidden.

| Entry and action | Actor and required scope | Requirement | Fixture and assertion | Isolated result and commit |
|---|---|---|---|---|
| Administration / sign-in, MFA, restore, logout | Tenant administrator | FR29–31 | 66 rejects wrong origin, tenant, invalid code and unavailable service. Late restore after sign-out cannot revive UI. Refresh cookie stays HttpOnly. | Passed b17ad68, 8f39c49 |
| All four roots and direct calls | Unauthenticated or foreign caller | FR29–34 | 115 opens four entries, checks wrong service and foreign requests, no credential storage | Passed 95336fd |
| Organization profile and location selector | Live administrator, location edits require manage_locations | FR05 | 121 rejects stale tenant replies, checks profile revision and receipt rollback | Profile passed ea935e4. Platform lifecycle remains blocked at 3ce3a1e |
| People, contacts and assignments | manage_users, assignment also requires manage_roles | FR01–02, FR30 | 69/122 create, search, edit, suspend, restore, soft-delete, conflict and uncertain write reconciliation. No unauthorized role change | Passed 48cc366, 2058d39 |
| Roles | manage_roles | FR30 | 72 custom role lifecycle, protected roles and delegation denials | Passed 3e4134d |
| Facilities | manage_locations | FR05–07 | 70/124 parent choice, create, change, deactivate and inherited inactivity | Passed 7f427d5, f7757c5 |
| Devices | manage_devices with authorized point lookup | FR07, FR20 | 73 register, edit, one-time authorization and retire. No stored enrollment secret | Passed 78daeab |
| Entitlements / plans and subscriptions | manage_access_plans or manage_subscriptions per operation | FR08–10 | 71/125 retirement, assignment, renewal, overlap, suspension, expiry, revocation | Passed 5cca9b0, b199847 |
| Entitlements / zone permissions | manage_access_permissions, independent selectors | FR11–14, FR18 | 126 direct and plan grants, schedule, expiry, suspend and revoke. No implicit selector rights | Passed 1431d3a |
| Biometrics and subject / consent, registration | manage_biometrics for metadata and removal. Separate subject proof for consent and capture | FR03–04, FR34 | 74/123 grant, renew, withdraw, synthetic capture, removal and replacement. No images, embeddings or tokens retained | Passed 3e85992, 9d8a552 |
| Overview and access decisions | view_access_logs | FR25–28 | 127/128 cursor and tenant binding, anonymous rows, DST, totals, accessible chart and table | Passed c47b1f8, 9147b71 |
| Gate commands and events | view_access_logs | FR20–27 | 67/68 simulated provenance and history separated from decisions | Passed b8de8c3, 66dcad2 |
| Administrative audit | view_audit_logs | FR29–31 | 67 filters, paging, denial independent of access reporting | Passed f5495b1 |
| Reception /operator | Receptionist with view_access_logs and separate MFA session | FR25–27, FR30 | 120 paged restricted projection, empty and failure states, expiry, no admin calls | Passed 3e0b6cd, ae45fac |
| Manual gate console | Simulation enabled, manual_gate_control, manage_locations and view_access_logs | FR20–24 | 99/131 STOP during movement, stale MFA, duplicate click, unknown reply, explicit confirmation, no late movement. Local obstacle and egress checks remain controller responsibilities | Passed e059eda, bc1a192, cc0c09c |
| Notification history | view_notification_history | FR32.6 | 112 combined filters, pagination, redaction and protected read receipts | Passed e790cd5 |
| Preferences / verified destinations | Independent subject | FR32.1–5 | 75/129 verify and opt out per event and channel. Provider delivery and outage isolation covered separately by 103–113 | Passed 5ce7585, cafb873, d8952e8 |
| Subject / access password | Independent subject proof | FR33 | 77 setup and revocation separate from consent | Passed 5d5405d |
| Terminal / face and password | Verified camera or terminal, independent device binding | FR15–24, FR33–34 | 78/96/98/130 synthetic challenge, denial, explicit fallback, consent loss, duplicate prevention and simulated outcomes | Passed 040c682, 59a011e, f0cedab, 169d026 |
| Shared controls, keyboard and status | All entries | FR31 and usability | 116/122 inline cancel and Escape, 132 entry bounds, focus, status and keyboard exit | Passed dbd7490, 2058d39, 7ed513a |

## Risk and limits

The focused 133 profile extends 66 with a direct POST while simulation is disabled and a two-tab DOM, URL and storage check after logout. The combined command adds the changed operator, subject, statistics, console and layout profiles. See [progress](../PROGRESS.md) for the new run and timing. Existing runs retain their original attribution. Review new failures before accepting any affected row.

Do not retain browser traces, request bodies or screenshots. Manual screen-reader announcements, actual device and toolbar zoom, field hardware, enrollment participants, production key custody, real notifications and physical gate safety remain outside this browser evidence. No browser control grants a platform lifecycle role.

### Step 158 — User acceptance testing

[Eight tasks and independent record template](UserAcceptance.md). The Chromium script uses actual Tab order and Enter for administrator sign-in, operator report reload and pagination, subject consent review and confirmation, and terminal synthetic challenge initiation. Other operations reuse existing controls. The subject and terminal checks inspect Web Storage and password fields. Reuse Step 151 `675b8b4` for the rejected operator profile edit, Step 129 `cafb873` for opt-out with 51 cancellations and unaffected preferences, and Step 149 `3446d8a` for tenant switching. Those controls are prior evidence only.

npm.cmd --prefix frontend run build passed. Disposable PostgreSQL 17.12 through 0034 with -BrowserStep 120 passed in 65.13 s. R1/R2 covered restricted 50 + 1 paging, aborted read and explicit recovery, expiry, denial and expected audit failures. Step 147 harness with FACEACCESS_TEST_PROFILE=148 passed in 110.01 s. A1/A2, S1/S2 and T1/T2 covered MFA, finite plan and suspension, one encrypted template then withdrawal, face grant, suspended password denial and explicit direct-grant fallback. Three decisions, one simulated opening and two local emails matched history. Zero unauthorized effects observed. Opt-out and operator edit denial retain separate prior evidence. Windows logged connection resets during closure. Both disposable clusters and credentials were removed. No attended results or signatures.

### Recovery 12 — Reconcile UI design and restore menu focus

npm.cmd --prefix frontend run build and disposable PG 17.12 through 0034 -BrowserStep 132 passed (57.61 s). The 114 layout harness checked 23 views at 320, 390, 720, 768 and 1440 px plus a CSS 200% sample with zero overflow. Escape, desktop visibility, keyboard and heading focus passed. Text contrast samples 15.58, 6.60 and 6.86. Recommend local reconciliation for 12 only, subject to management review. No duplicate credit for 114. Screen-reader, device, actual toolbar zoom and attended acceptance remain open.
