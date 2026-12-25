# Physical biometric pilot protocol

## Approval before capture

The approved Step 82 engineering scope permits preparation and synthetic tests. Real-face capture requires a separately documented management decision, institutional approval or a documented institutional determination, and explicit adult participant agreement for each applicable activity. It also requires attended completion of the [Step 81 camera check](WindowsCameraVerification.md). Obtain separate opt-in for encrypted enrollment and live evaluation, explain withdrawal, the password alternative, handling of results and the time of deletion, and allow someone to decline without penalty. Select a named operator and a closed indoor room with no incidental faces or mirrors in the scene. Clear the activity with the room owner.

The operator holds the approvals offline and creates a current-user-only JSON file outside the repository. The file is an operating record for the approved session. The local profile checks its shape, scope and expiry. The named operator must verify the original authorizations independently. It does not authenticate approval references with an external authority.

| Field | Contents |
|---|---|
| `scope` | `ISOLATED_REAL_FACE_PILOT` |
| `management_reference`, `institutional_reference`, `camera_verification_reference` | Nonempty references to the validated records. Keep source records offline. |
| `expires_at`, `selection` | An explicit UTC deadline no more than four hours ahead and the locally enumerated camera selection. |
| `participants` | Two to twelve entries with a unique `pilot-…` alias, a separately provisioned Argon2id `password_hash`, a unique `consent_reference`, and separate boolean `enroll` and `validate_recognition` fields. Include at least one eligible enrolled subject and one eligible unknown subject. |

The participant sets and controls their passphrase. Create the PHC using the existing `backend.activation_crypto.create_password_hash` helper with private input and write it directly to the approval file without printing it or storing the raw passphrase. Use participant aliases only. Keep the file and any operational notes out of shell transcripts, synced folders, repository fixtures and logs.

### Sign-off packet for the named operator

Keep a dated record of each item outside Git. Use a new session window and references if the protocol, operator or cohort changes.

| Sign-off | Required record |
|---|---|
| Management | Written authorization specifically for real-face capture, approved protocol revision, date and location, named operator, cohort and trial ceilings, scope of allowed evidence, retention deadline and criteria for stopping. |
| Institution | Written ethics approval or authorized written determination, plus explicit permission for the selected room and data handling where applicable. Record the institutional contact for withdrawal or a privacy incident. |
| Participants | Adult eligibility confirmed privately. Explicit opt-in for each activity, with enrollment and evaluation separate. Explain transient camera frames, encrypted templates, aggregated scores, deletion deadline, password fallback and how to withdraw without penalty. Each unknown probe participant explicitly consents to evaluation without enrollment. |
| Camera and room | Final Step 81 acceptance, local device selection, unobstructed room with no incidental faces or reflections, 640 × 480 verified operating mode, and a dry walkthrough of stop and cleanup using synthetic evidence. |
| Test freeze | Target four enrolled adult volunteers and two unknown adult volunteers, five attempts per person. Freeze the planned lighting/pose conditions, ordering, cohort size and outcome definitions. Record deviations and unavailable cases explicitly. Use the baseline threshold and ambiguity margin for the entire cohort. |

Validate the private manifest before the session using the pinned Python executable. This check reads only the manifest, does not initialize a database or open a camera, and emits no roster or approval values. The operator still checks the underlying approvals.

```powershell
$pilotPython = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\cpython311-win64\Scripts\python.exe'
& $pilotPython -B tests/database/physical_pilot.py --check-approval '<private local approval file>'
```

## Attended execution

After the external approvals and the attended camera verification are documented, run from a Windows terminal with the [local setup prerequisites](../README.md#run-the-isolated-fyp-application) and the optional camera wheel installed. Use the Windows console directly so interactive passphrases remain hidden and the operator can interrupt execution.

```powershell
pwsh -NoProfile -File ./Start-FaceAccessDemo.ps1 -PhysicalPilot -PilotApprovalFile '<private local approval file>'
```

The physical profile starts its own disposable PostgreSQL cluster and independent subject providers. It does not compose the simulator, external providers, access decision or command-writing workers. Participant authentication and a renewed explicit confirmation precede each physical action. Enrollment uses the Step 58 preflight and protected HTTPS persistence path. Recognition uses the verified camera binding, private tenant reader, recognition-only custody and candidate-set revalidation. Local text presents the fresh randomized turn and neutral return with a short response interval. The participant may stop or skip instead of responding. Use only the private console in the room. Validate that its turn directions and pacing are usable on the actual camera during attended approval. Press Ctrl+C to stop an in-flight attempt or the session. Close the session immediately at withdrawal of the overall protocol, room interruption or the approved end time. The source independently rejects a capture after expiry.

## Evaluation and disposal

- Before collecting evidence, freeze a cohort plan. A practical target is six adult volunteers, four enrolled and two independently consenting unknown probes, with five separate evaluation attempts per participant. Record actual sample and candidate counts, neutral versus mildly varied indoor lighting and pose, the device and model versions, and every attempted outcome. Record failures at setup separately. Add additional consenting multi-face trials only if all visible adults explicitly agree. Do not replay recordings or collect media samples.
- Keep enrollment and evaluation captures distinct. Use the existing 0.363 cosine threshold and 0.05 ambiguity margin. Classify correct identity among enrolled trials, unknown rejection among unknown probes, false acceptance as an unknown probe receiving a match, and false rejection as any enrolled attempt failing to return that person's match. Count wrong-identity matches and inconclusive/liveness outcomes separately. Report counts and denominators before interpreting rates. Any exploratory threshold study needs independently held evaluation data before changing defaults.
- The console returns aggregate counts and nearest-rank p50/p95 for the recognition action including the local challenge. Keep that timing distinct from browser-to-result latency. The already recorded synthetic browser baseline remains available. Measure browser-to-result on an approved real pilot interface before comparing it to production NFR01. Human movement, sample size and local lighting make this pilot unsuitable as evidence of production liveness assurance or representative accuracy.
- Support subject withdrawal at any time through the independent provider. Verify template removal on withdrawal. If someone withdraws from the evaluation or asks to remove their evaluation data, discard the aggregate run rather than trying to recover identities from its totals. Keep no participant-level results in Git. End the session immediately when work is finished and verify that the disposable PostgreSQL cluster, credentials and key-holding process are gone. Store no copies or backups of the disposable database. Keep only authorized aggregate metrics. Handle approval records separately under the institution's policy.

Management accepted the successful Step 81 capture evidence. Final Step 81 Windows checks and Step 82 participant and protocol authorizations remain pending. The hardware profile has not been run with real subjects. Accuracy, false acceptance, false rejection, real latency and attended erasure evidence remain pending.

The focused `test_physical_pilot.py` suite passed three checks for approval deadlines and distinct cohorts, private prompt sequencing, and aggregate denominators and percentiles. The disposable PostgreSQL 17.12 enrollment regression passed using `-ThroughMigration 23 -AdministratorLoginOnly -RoleAdministrationOnly -FacialEnrollmentOnly -FacialEnrollmentAcceptance`. The synthetic recognition pipeline regression used the private pilot composition with the challenge fixture and passed with `-ThroughMigration 24 -AdministratorLoginOnly -RoleAdministrationOnly -FacialRecognitionOnly -RecognitionPipelineOnly`. Both clusters stopped and were removed. Instructions for the pinned test environment are in [vision setup](../tests/vision/README.md).

The offline manifest check accepted a current synthetic fixture and rejected the same fixture after expiry. The three focused pilot tests passed again. The fixture was removed and no real approval data, database, or webcam was used.
