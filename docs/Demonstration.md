# FaceAccess | Presenter runbook

**Loopback simulation only.** Use the [installation guide](Installation.md) and the [reviewer walkthrough](../README.md#reviewer-walkthrough). This variation leaves out the initial direct grant and manual commands. Stop if the environment contains real data, a live provider, a real camera or connected hardware. Never show the desktop, command console, browser developer tools, codes, authenticator seed, private handoff files, QR, pins or certificate material. Project only a sanitized application view after authentication. Keep the [offline copy](Defense.pdf) open.

## Before projection

Use the reviewed checkout with installed prerequisites and verified caches. Set PYTHONPATH as in the installation guide. Use a fresh private browser profile and only current fixture pins. For an isolated automated run in PowerShell 7 use the following commands from the project root. Each launcher invocation starts a new disposable environment.

```powershell
$env:PYTHONPATH = (Get-Location).Path
$env:npm_config_offline = 'true'
pwsh -NoProfile -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation -Smoke
if ($LASTEXITCODE) { throw 'Stop at preflight' }
$env:FACEACCESS_TEST_PROFILE = '148'
try {
    pwsh -NoProfile -File ./Start-FaceAccessDemo.ps1 -IsolatedSimulation -Verify
    if ($LASTEXITCODE) { throw 'Switch to recorded evidence' }
} finally { Remove-Item Env:FACEACCESS_TEST_PROFILE -ErrorAction SilentlyContinue }
```

For a presenter-controlled run omit both Smoke and Verify. Check the four current HTTPS origins. Never reuse old ports or credentials. Use the generated reviewer and administrator in separate contexts. Make the verification code available privately through the launcher inbox. The automated run verifies Email through the protected service and uses scripted browser actions for the journey. It advances a fixture admission clock after provisioning. Live SQL and MFA expiry still apply. If the presenter session expires, authenticate again privately and reconcile existing state before continuing.

## Cue sheet

These are pacing estimates, subject to the actual defense allocation. Allow setup time before the talk.

| Budget | Presenter action | Audience check |
|---|---|---|
| 90 s | Administrator MFA privately. In Entitlements add Journey for five days, assign the reviewer a current subscription, grant **only the plan** Demo zone. | No independent direct grant. |
| 90 s | In Subject explicitly grant consent, use the consent ID in Synthetic capture, then enroll Access password privately. In Notifications verify Email and enable access granted only. | Enrollment confirmation and preference state, no image or template payload. |
| 45 s | In Terminal select Check synthetic face access once. Wait for the separate simulator and local mail sink. | One face grant. One automatic OPEN. |
| 60 s | In Subscriptions suspend the current term. Withdraw consent, retry the synthetic face path and explicitly submit the password for a denial. | The password denial records a decision. The earlier fallback prompt records none. |
| 45 s | Add an independent current user permission to Demo zone, leaving the term suspended. Explicitly choose password again. | Password grant without another OPEN. |
| 60 s | Compare Access decisions, Gate commands, Gate events and Notifications with the table below. | An acknowledgement alone does not prove movement. |

| Ordered decisions | Command and event | Local email |
|---|---|---|
| FACE GRANTED | Linked automatic OPEN, acknowledgement, start, result, COMPLETED and one SIMULATED GATE_OPENED | SENT |
| PASSWORD DENIED | None | None |
| PASSWORD GRANTED | None | SENT |

These are synthetic outcomes. The fixture compares record IDs and fields to PostgreSQL and checks one encrypted enrollment before withdrawal and no retained template afterwards. The two messages go only to the local SMTP sink.

## Interruptions and fallback

* Missing model path or failed smoke login — stop before projection. Restore verified inputs and start fresh. Never bypass validation.
* Lost start reply, missing mail, deadline or stale display — freeze the journey. Do not resubmit uncertain mutations. Reload only the authorized histories explicitly. With profile 147 in place of 148 the drill rolls back an audit failure, discards a committed start response and interrupts a browser read. Expect one acknowledged command with no recorded outcome, no automatic repeat and a successful explicit history reload.
* If unresolved, switch to **recorded evidence**. Open [slide 8](Defense.pdf#page=8) at revision 8af24b7, identify the earlier eee734e run, then trace its decision branch on slide 5. Read the three rows aloud. Do not suggest that the interrupted run produced them.
* Stop the interactive launcher with Enter. Close the private browser profile. Confirm disposable cluster, reviewer files and listener cleanup. If anything remains, isolate the workspace and stop. Relaunch only after confirming cleanup. Do not reuse a disposable identity.

## Rehearsal record • 28 December 2026

Windows, disposable PostgreSQL 17.12 through 0034, pinned vision environment and loopback fixtures. Numbers below are stopwatch seconds from process start, rounded to milliseconds. They include local environment overhead. Automated durations do not predict live presentation pace.

* Two initial profile 148 attempts stopped at an opening/mail barrier and an unspecified browser status timeout. Both cleaned up. The available errors do not identify the root cause. Added redacted checkpoint diagnostics. Two subsequent independent runs reconciled by 92.003 and 96.825 s with cleanup by 99.625 and 106.696 s. Treat these as preliminary because the script originally tested the password denial before withdrawal.
* Profile 147 reached readiness at 35.976 s, reconciled rollback, lost start, deduplication and browser read recovery at 82.991 s and removed its cluster and credentials at 91.506 s. A nonexistent model path failed preflight. With the correct model path and offline npm cache, launcher smoke reached all four origins at 58.500 s, completed protected login at 59.908 s and confirmed cleanup at 70.266 s.
* With network access disabled in the browser, the deck navigated to the three recorded rows on slide 8, identified eee734e and returned to the local activity figure on slide 5. No private handoff or live result is part of the fallback.

### Final order

The acceptance harness uses the same profile 148 with password denial moved after withdrawal. Each run starts a fresh cluster and four listeners via Invoke-TenantIdentityIntegration.ps1 with LocalDemo and DemoVerify. It reuses the verified frontend build. No change to application deadlines or permission logic.

| Fresh run | Startup | Walkthrough duration | Shutdown to server stop | Cleanup after stop | Total including four closed-port probes |
|---|---:|---:|---:|---:|---:|
| A | 39.888 | 59.766 | 8.014 | 0.549 | 116.410 |
| B | 37.385 | 57.250 | 7.577 | 0.509 | 110.892 |

Both runs passed the three-row reconciliation above, including protected histories, audit sequence and zero WhatsApp calls. Each temporary server stopped, its cluster and credentials were removed and all four former ports refused connection. Automated verification skips creation of the interactive reviewer file. Filesystem cleanup is not a guarantee of media erasure. The two early failures remain a reason to keep the offline fallback ready.
