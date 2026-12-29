# Step 170 — Repository and university handoff review

**Owner review required. No release.** Inventory at `c970845` on 2026-12-28, Windows x64. The source rehearsal includes these 362 tracked files by directory and reviewed type. Recount at the final candidate. Keep the reviewed SHA and independent digest together. The Git-based verification harness requires a checkout of that SHA, not just a ZIP.

| Included at baseline | Responsible reviewer | Entry, prerequisites and evidence |
|---|---|---|
| Root 8 | Maintainer | [README](../README.md), guidance, trackers, ignore rules, local demo, native bench and offline verification launchers. PowerShell 7 and reviewed offline inputs |
| backend 64 | Backend lead | [Python entry](../backend/main.py), [stack](TechStack.md), CPython 3.11.9, Step 161 wheel hashes |
| database 67 | DBA | [Migration runner](../database/Invoke-Migrations.ps1), [setup](../database/README.md), PostgreSQL 17.12 with tested extensions, 162 |
| frontend 27 | UI lead | [Instructions](../frontend/README.md), locked Node 22.20.0 and npm 10.9.3 rehearsal, four HTML entry points, 163 |
| firmware 17 | Controller lead | [Native and emulator instructions](../firmware/README.md), MSVC Build Tools and pinned ESP-IDF 5.5.7, 135 and 157 |
| tests 141 | QA | [Disposable integration profiles](../tests/database/README.md), [synthetic vision](../tests/vision/README.md) and native fixtures |
| docs 38 | Documentation lead | [Requirements](Requirements.md), eight editable source and PNG pairs, safety forms and evidence. [Readiness review](ReleaseReview.md) retains all holds |

The [local check](../tests/database/delivery_review.py) rejects unclassified tracked paths. Exclude Git metadata, local settings, credential and reviewer material, caches, wheels, models, generated builds, dumps, screenshots, private records, logs and traces. Use synthetic data only. Review changed files individually before any handoff. Scope includes case-sensitive relative Markdown file references, not external availability or fragment accuracy. Owner must confirm the final links and diagram currency.

## Exposure and governance

Available local refs at review contained 329 commits and 2,204 unique blobs. Inspected thumbnails of all 18 PNG versions including ten historical versions. All depicted diagrams. No screenshots identified. Automated checks cover disallowed paths, private key markers, common token and credential URI forms, selected personal-address and home-path patterns, unexpected binary data and the extracted candidate. The first personal-path expression also matched API and schema prose. Corrected it and tested synthetic controls. No unresolved high-risk matches observed within that scope. This cannot rule out unknown formats, concealed material, personal names, image metadata or embedded content. Commit author metadata, unreachable history, forks, external ref contents, issue attachments and remote artifacts need private owner review. A suspected exposure halts handoff. Notify owners privately, contain and revoke affected material, then recheck. No automatic rewriting.

At review local `origin/main` (`8b2465e`) was an ancestor, 0 main-only and 286 development-only commits. Public visibility and default main were last observed at `5b0c0f2`. Reconfirm with the repository owner. Keep organization administration limited to designated owners, maintainers limited to required maintenance, contributors to approved development changes, independent reviewers read-only where sufficient. Owner must verify actual grants and collaborators, protected branches and reviews, workflow and billing settings, artifact visibility, and permission to distribute. Obtain independent candidate SHA and digest verification before handoff. No role, visibility, workflow, tag, branch policy or release changes authorized.

No root license or complete redistribution notice set established. Maintainer and university must clear project ownership and permitted distribution. Dependency reviewers must check Python wheel and npm lock entries, PostgreSQL extensions, ESP-IDF, compilers, browser and development tool notices. Model pointers at OpenCV Zoo `48b10fa` carry YuNet MIT and SFace Apache-2.0 references in the stack. Verify exact notices, provenance and training data terms before any authorized redistribution. No vendor binaries included.

## University prerequisites

This historical checklist describes the Step 170 baseline. Steps 171–175 subsequently received local documentation approval. See the private review checkpoint below for the remaining holds.

| Roadmap item | Existing input | Required before handoff |
|---|---|---|
| 171 | Eight diagram pairs | Author review of currency |
| 172 | Service contracts | Reviewed API reference |
| 173 | Setup and local rehearsal instructions | Independently repeat on clean host |
| 174 | Interface notes | Approved role-specific instructions |
| 175 | Design and database records | Technical review |
| 176 | Progress and redacted evidence | Confirm final test scope and external holds |
| 177 | Requirements, limitations and evidence | Approved final report and attribution |
| 178 | Project evidence | Approved presentation |
| 179 | Synthetic demo | Authorized, isolated walkthrough |
| 180 | Rehearsal archive | University and management sign-off on exact final files |

University liaison must confirm official rubric, submission rights, audience and visibility, required naming, formats, attribution, size, deadline and submission channel. No submission assumption follows from a public repository.

## Package G — Current repository review

At development `360f63f` on 2026-12-29, the 393 tracked files comprise root 8, backend 67, database 69, frontend 27, firmware 20, tests 153 and docs 49. Retain the reviewers above. The additional test text file is the 106-signature disposable lifecycle inventory. Only its exact path was added to the exporter. Including the cutover source conveys no authority to run it. The launcher still uses ordinary 0034 for synthetic smoke.

Step 170 scanned 2,600 unique reachable blobs across local refs (387 commits) and checked 1,287 local Markdown references in the baseline tree. Eight PNGs, two pinned PDFs and 383 text files passed classification. No scoped exposure findings. The prior 376-file staging pair was retained. Compared with `2c8f107`, the Python requirements, Windows wheel lock, frontend package and lock, diagram pairs, academic HTML and PDFs were unchanged. Reuse [installation evidence](Installation.md), [stack provenance](TechStack.md) and the preceding licensing holds. Package E verified 30 hash-locked offline wheels. Package F separated the ordinary pin and the 0035 digest. Neither verifies current advisories or grants distribution rights.

Cached origin/main `8b2465e` had zero main-only and 344 development-only commits at review. Only development was fetched. Visibility, live roles, protected-branch settings and university terms remain owner checks. Keep archives outside Git. Review named authors, metadata and rights independently before sharing.

## Package G — Step 180 private candidates

Use this record for the current private pair. The earlier pair below is historical. Neither pair is authorized for delivery. The record and final staging tool intentionally follow the frozen input commit to avoid self-reference.

| Review item | Verified value |
|---|---|
| Source including the consolidated [owner checklist](../ROADMAP.md#owner-action-register) | `2022fea1ccff13fc0424bbb4fd3467500d5845fa` |
| A.zip and B.zip SHA-256 | `db37d71842bff099420636ee64d298ac909642f110845ab7854d5a0993351cf4` |
| MANIFEST.tsv SHA-256 | `6833fd3c4483a583ce194cdf9f3eaa862f20a69a7fc1516b92de31b5259a2951` |
| Coverage per ZIP | 393 payload paths plus one manifest, 1,289 local Markdown references, eight editable diagrams with images and two pinned PDFs |
| Reachable local history at freeze | 2,570 text blobs, 34 diagram blobs and two pinned PDF blobs |

Run the staging command below from the **post-freeze review checkout** with the source commit available. The embedded older tool still points at the historical revision. The staging process creates a new private review directory under local FaceAccess application data. Compare both SHA-256 values independently. Every extracted file matched its source hash. Each entry had fixed timestamp and permissions without ZIP comments or extra fields. Preserve the academic versions listed below as dated results. Consult [progress](../PROGRESS.md) and [current release holds](ReleaseReview.md) for subsequent changes. No approval of attribution, private metadata or redistribution is inferred.

An independent local reread found A and B byte-identical. A fresh temporary extraction of B passed ZIP integrity, manifest verification, the extracted release review (52 requirements, 15 decisions, seven disabled switches) and the [installation smoke](Installation.md) in 67.86 seconds for the launcher. It used existing Windows prerequisites, offline npm, pinned models and ordinary 0034. Four loopback origins reached readiness, protected administrator login passed and disposable credentials, database and temporary extraction were removed. This same-host check does not replace a second reviewer or fresh-machine testing.

## Step 180 — Historical private review checkpoint

**Staged only.** The two local ZIPs are private candidates for verification. Neither has distribution authorization, a submission receipt or an acknowledgement. No release or upload was made. The frozen payload precedes this review record to avoid hashing itself.

| Input | Revision or digest |
|---|---|
| development source, [runbook](Demonstration.md) and browser checks | `2c8f107b454c4d1df2122e54f3c5e35a5593fa2f` |
| Diagram pairs, API, installation, user manual and technical guide | Local documentation review through `28094c6` |
| [Results](TestResults.md), [report](Report.pdf), [defense](Defense.pdf) | `d3c1e73`, `48debc6`, `8af24b7` respectively. Edit [manuscript](Report.html) and [slides with notes](Defense.html) in place with adjacent figures. |
| A.zip and B.zip SHA-256 | `d71aa40463a38af50b4f8ece3ed87e9a4f0af621b262d737c0168aa23f8dbdcf` |
| MANIFEST.tsv SHA-256 | `c058df17a10f4b27a532ccbc6e9572a6ab0f056faa2a87db67bc123e82fe7b0f` |

On Windows with the [installation environment](Installation.md), run `& $python -B tests/database/delivery_review.py --stage-180` from the **review checkout containing this update** with PYTHONPATH set to its root and $python pointing to the dedicated interpreter. It needs the frozen Git object and the private local FaceAccess application data directory. The historical frozen checkout contains the original Step 170 tool, without this later staging option. No archive needs to be put in Git. Tested with Git 2.56.1.windows.2, CPython 3.11.9, PowerShell 7.6.11, Node 22.20.0, npm 10.9.3 and PostgreSQL 17.12. Use the same Git archive and line-ending configuration. Stop on any mismatch.

Each clean export includes 376 payload files and a manifest listing their paths, lengths, hashes and review dispositions. The manifest excludes itself. Both ZIPs have fixed timestamps and no extra fields or comments. All extracted payloads and both manifest digests matched. Checked 1,219 internal references in 39 Markdown files including the page-8 fallback. Offline setup needs separately verified model, runtime and package caches. No vendor packages, models, database data, certificates or Git history are bundled.

The initial handoff check mistook a PowerShell URI cast for a link. The corrected parser requires a complete Markdown target. Reachable history at freeze included 2,263 text blobs, 34 diagram blobs and two reviewed PDFs. PDF admission requires exact hashes. Reviewed rendered pages, local file references, author fields, slide notes, diagram sources and prior Step 170 exposure evidence. These checks cannot certify every historical object or guarantee absence of private metadata. Any unresolved exposure blocks distribution.

### Independent sign-off

1. A second reviewer must reproduce the archive and compare both digests above independently. Confirm file dispositions, diagram source fidelity, readable figures, extracted setup, disclosures and unresolved risks. Recheck personal data, binary metadata, history and licensing separately under owner oversight.
2. Confirm attribution and redistribution rights for source, figures and dependencies, including the outstanding notice requirements above. Obtain owner permission, academic instructions and management authorization for the exact digest, destination and audience. Rebuild and re-review any change.
3. Only an authorized submitter can record submission with date, digest and receipt. Record acknowledgement separately. Until then Step 180 stays partial. The [recovery roadmap](../ROADMAP.md#recovery-roadmap) and [release holds](ReleaseReview.md) continue independently.

A separate fresh extraction of B passed the isolated launcher with offline npm installation, build, model preflight and migrations. Four origins were ready at 52.326 s, protected administrator login passed at 53.679 s, and the temporary cluster and credentials were removed at 62.046 s. This reused installed prerequisites on the same Windows host. The temporary smoke extraction was removed. Keep both private staging copies outside source control.
