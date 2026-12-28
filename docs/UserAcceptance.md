# Step 158 — User acceptance records

**Independent review pending for all four roles.** These scripts use synthetic records and loopback services. Automated outcomes are recorded in [the browser evidence](FrontendEvidence.md). No participant, equipment, service or production approval follows from a script passing.

## Task sheet

Use distinct authorized test accounts and clean sessions. A demo grant is a software decision. A simulated movement requires its own history record. Never use a real face, phone number or mailbox. Use the synthetic challenge source only.

| ID | Role and screen | Setup and task | Expected result |
|---|---|---|---|
| A1 | Administrator · sign-in and Entitlements | Sign in with MFA, assign a five-day plan and grant its zone to the plan | One current term, one plan grant, correct user and tenant, no direct grant yet |
| A2 | Administrator · Subscriptions and reports | After T1 suspend the current term and check the T2 denial | Revision accepted once. History distinguishes the earlier face grant and simulated opening from the later password denial |
| R1 | Receptionist · Reception | Request recent decisions, recover explicitly after a read failure and advance one page | Failure clears rows. Reload shows only allowed fields. Second page completes 50 + 1 fixture rows |
| R2 | Receptionist · restricted operation and timeout | Check an administrative edit is forbidden using the supervised denial fixture. Revisit Reception at session expiry | No write or administrator workspace. Table clears, new sign-in required |
| S1 | Subject · Consent and Synthetic capture | Independently authenticate, review and confirm consent, then authorize one synthetic capture | One encrypted template, metadata only. No administrator substitution or retained browser secret |
| S2 | Subject · Consent and Notifications | Withdraw after T1. In the verified destination fixture disable an opted-in channel for one event | Template unavailable, targeted pending jobs cancelled, unrelated events and channel unchanged |
| T1 | Terminal · synthetic face | With A1 and S1 satisfied, use the challenge and verify the grant | One face decision and one correlated simulated OPEN. No private score or identity shown |
| T2 | Terminal · password alternative | After withdrawal choose password with a separate direct grant. Also test the suspended plan alone with no direct grant | Face unavailable, no automatic switch. Explicit fallback grants only with a valid permission. Denied attempt creates no movement |

For the automated journey exercise the suspended-plan denial before adding the independent direct grant. Use a separate operator session for timeout. Keep the notification fixture independent of the entitlement sequence. Do not change participant consent or live credentials to manufacture a failure.

## Independent record template

Before any attended review obtain separate authorization, voluntary agreement, approved sample size per role, accessibility accommodations, allowed assistance and measurable limits for completion, errors and time. Use an authorized reviewer and record results privately. No names, credentials, screenshots, biometric material or contact details in Git.

| Task | Expected result reference | Actual result | Independent completion | Time (s) | Errors / assistance | Issue / owner / retest | Reviewer disposition |
|---|---|---|---|---|---|---|---|
| A1 | A1 above | Pending | — | — | — | — | Unsigned |
| A2 | A2 above | Pending | — | — | — | — | Unsigned |
| R1 | R1 above | Pending | — | — | — | — | Unsigned |
| R2 | R2 above | Pending | — | — | — | — | Unsigned |
| S1 | S1 above | Pending | — | — | — | — | Unsigned |
| S2 | S2 above | Pending | — | — | — | — | Unsigned |
| T1 | T1 above | Pending | — | — | — | — | Unsigned |
| T2 | T2 above | Pending | — | — | — | — | Unsigned |

Use one copy per trial. Include revision, environment, date, anonymous trial reference, authorization reference, deviations, keyboard path and accessibility observations. Summarize attempted, independently completed, assisted, failed and skipped tasks by role. Retain all failures. Require the preapproved thresholds, independent dated sign-off per role, documented retests and zero unresolved critical safety, privacy or authorization failures. Missing evidence keeps acceptance pending.
