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

All are pending. This checklist maps existing materials only. It does not initiate subsequent work.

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
