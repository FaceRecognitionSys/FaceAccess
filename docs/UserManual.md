# FaceAccess user manual

This walkthrough is for the isolated university demonstration. Use synthetic identities and the URLs printed by the [Windows launcher](Installation.md). Keep the session's private instructions out of screenshots, reports and chat. Never use a real face, destination or personal password. The terminal cannot move hardware.

**Choose the correct screen.** Administrator manages the organization. Subject records personal authorization. Notifications manages delivery choices under a separate sign-in. Terminal requests an access decision. Reception is an optional restricted page on the administrator origin, available only in the supervised receptionist fixture.

## Administrator

1. Enter **Organization ID**, **Username**, **Password** and the current **Authenticator code**. Choose **Sign in**. Check the organization before making changes. If sign-in fails, check the current launch, account and authenticator clock privately. Avoid repeated attempts. Sign in again when MFA freshness expires.
2. Open **People**, use **Search people** to find a synthetic user or **Add user** to create one. Review the identity and role before saving. Use **Save contact** for the selected channel. A saved address still needs independent verification. Review the current role before **Assign role**. Use **Roles** to inspect allowed capabilities. System definitions and protected administrators have extra safeguards.
3. Use **Organization profile** for permitted name and address edits. Organization suspension and deletion are unavailable. In **Facilities** select location, then zone, then access point. Check the time zone and inherited activity before confirming changes. Deactivating a parent prevents dependent entry. **Devices** manages registrations. Treat enrollment authorization as a one-time secret. Use **Dismiss enrollment secret** when done. No physical device is needed.
4. Under **Entitlements**, choose **Plans** then **Create plan**. Check exact price, currency and duration. In **Subscriptions**, use **Assign subscription** for the intended user and plan. To extend a finite term use **Renew subscription**. Terms cannot overlap. Suspension removes eligibility, while revocation ends the assigned authority.
5. In **Zone permissions** choose **Create permission**. Select **Direct user** or **Access plan**, the intended zone and dates. Start is inclusive and end exclusive. Use explicit offsets for absolute timestamps. Daily schedules use location time. An overnight window crosses midnight. A valid independent grant can still allow entry after another grant ends. For a plan-only denial test, leave direct access unset.
6. In **Biometrics**, select the subject and choose **Load biometric records**. Review consent and template metadata. Confirm removal only for the intended record. A subject must independently authorize new enrollment. Administrator access cannot replace that confirmation.
7. Check **Authorization overview** for decision totals. Use **Access decisions** for individual outcomes, **Gate commands** for requests, **Gate events** for simulated movement, **Notifications** for delivery and **Administrative audit** for privileged actions. A grant alone proves neither opening nor passage. An anonymous row can be valid history. Adjust the reporting period and time zone before comparing totals.

**When an edit fails**, reload the affected record and compare its latest state before deciding again. A timeout may follow a committed change. Do not submit again just because the response was lost. If a selector or page is unavailable, ask an authorized administrator to verify access. Never switch identities to bypass a restriction. Choose **Sign out** before leaving.

### Manual gate console

Only an authorized, freshly authenticated administrator can use this simulator. Select **Manual gate console**, load the intended access point, then select **Operation** and an operation-specific **Reason**. OPEN requests entry, CLOSE requests safe closure and STOP requests a stop. Choose **Review command**. Check the point, operation and reason. Choose **Confirm command** once or cancel.

Use **Check command status** and compare **Gate events**. Acknowledgement, movement start and completion are separate. Expired commands cannot authorize new movement. For the obstacle demonstration enter `obstacle` in the local launcher before a simulated CLOSE. Review the resulting event. Enter `clear` to remove the simulated obstruction. Never assume automatic restart. Local safety inhibition and emergency release remain independent.

If the outcome is uncertain, check history before **Reconcile original request**. Reconfirmation can accept a previously unrecorded command. Proceed only if still safe and intended. **New command** starts a different request. If status cannot be established, stop and refer the case to the reviewer.

## Receptionist

Use the supervised receptionist fixture with its assigned organization and independent MFA account. The ordinary demonstration does not supply this login. Open the administrator origin's `/operator` page when enabled. Confirm **Receptionist sign-in**. Enter the assigned credentials and current code. The **Reception** heading identifies the organization.

Choose a UTC interval of at most 24 hours. Use **Load report** and read **Recent decisions** by UTC, point, method and decision. Use **Next page** if available. After a failed read the rows clear. Load the report explicitly again. A five-minute session has no refresh. Sign in again after expiration or select **Sign out**. No editing, statistics, personal profiles, administrative audit or manual controls are authorized.

## Subject

Use the launcher's synthetic subject account. A subject sign-in password is separate from an access password. Each purpose has its own authentication.

1. Open **Subject**, select **Consent** and **Sign in as subject**. Choose **Grant consent**, then **Review action**. Read the purpose, policy and term. Confirm explicitly and choose **Confirm and apply** only if you agree. Record the returned **Consent ID** privately for this run.
2. Select **Synthetic capture**, sign in again and enter the active consent ID. Review the action and confirm. The system uses synthetic frames. No webcam or upload is required. Expect safe metadata only. If rejected, check account and consent eligibility and start a fresh review. For replacement, confirm removal of the old template with the authorized administrator and authorize a fresh enrollment.
3. For **Renew consent** or **Withdraw consent**, use the matching consent ID and review the requested action. Withdrawal invalidates affected templates. Re-enrollment needs current authority. Password access remains independent.
4. Under **Access password**, sign in and choose **Enroll access password**. Review the action, enter a disposable password of 15–128 characters and confirm. To disable this credential choose **Revoke access password** and review again. Expired evidence requires a new confirmation.

### Notification preferences

Open the separate **Notifications** URL and **Sign in as subject**. Verify the intended Email or WhatsApp destination. For this local simulation enter `inbox` in the launcher and retrieve the current code from its private file. Use **Confirm destination** in the same session. If the destination changes, verify the new value again.

For each eligible event review each channel independently and choose **Confirm preference**. Enable only Email, only WhatsApp, both, or leave both off. To opt out, disable the selected channel for that event. **Reload preferences** to confirm the saved choice after a conflict. A pending job may be cancelled, while an accepted message may already have left the queue. Delivery uses local fixtures only.

## Terminal user

Choose **Check synthetic face access** once. The fixture provides the challenge frames. **Cancel face check** ends the local wait. A grant in the configured simulation may produce an OPEN. A denial, timeout or unavailable service gives no permission to enter. Never infer movement from the display.

To choose password access explicitly, enter **Username** and **Access password**, then **Check access**. The demo returns a decision only. Withdrawal of facial consent does not disable this option. Both methods require current access permission. If the result is uncertain, have the administrator check history before **Start a new request**. Do not repeat submissions while one is pending.

## Keyboard, small screens and review

Use Tab and Shift+Tab to move, Enter to activate a focused button and Space to toggle a checkbox. Use **Skip to content** where offered. On small screens open **Menu**. Check the destination heading after navigation and the focused control after closing a dialog. Read status messages before proceeding. Scroll within wide tables to see all columns. At high zoom keep confirmations and cancellation controls visible.

Use the [independent review sheet](UserAcceptance.md) for the eight scripted outcomes. [Browser evidence](FrontendEvidence.md) covers automated success, restrictions, recovery, focus and responsive layouts. Independent human acceptance is pending.
