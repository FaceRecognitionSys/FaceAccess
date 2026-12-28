# Isolated Step 57 vision checks

Run from the repository root in a dedicated Python 3.11 Windows x64 CPU environment. [Pinned artifacts and notices](../../docs/TechStack.md#step-57-isolated-vision-baseline)

```powershell
$vision = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision'
py -3.11 -m venv (Join-Path $vision 'cpython311-win64')
$visionPython = Join-Path $vision 'cpython311-win64\Scripts\python.exe'
& $visionPython -m pip install --only-binary=:all: --require-hashes -r backend/requirements-vision-win64.txt
& $visionPython -m pip install -r backend/requirements-activation.txt
& $visionPython -m pip check
```

Provision the two full ONNX files and their corresponding license notices from OpenCV Zoo at revision `48b10fa505aeb51fbd127fc60a5c660040e823b7`. Fetch the LFS object bytes via the pinned repository’s media endpoint under its corresponding model directory. Compare each complete file with the byte count and SHA-256 in the linked manifest before placing it in the local model directory. `Get-FileHash -Algorithm SHA256 -LiteralPath <file>` verifies the local digest. The model and license files live outside the repository. The alignment module also checks the bounded bytes it passes to OpenCV against the pins on every model load.

```powershell
$env:FACEACCESS_VISION_MODELS = Join-Path $vision 'models\48b10fa505aeb51fbd127fc60a5c660040e823b7'
& $visionPython -B -m unittest discover -s tests/vision -v
```

## Focused Step 57.1 results

**Six checks passed** on Python 3.11.9 with OpenCV 4.13.0, `opencv-python-headless` 4.13.0.92 and NumPy 2.2.6. Both pinned OpenCV Zoo files matched their expected local byte sizes and SHA-256 values. The source license notices were retained locally. The hash-pinned wheel installation and `pip check` succeeded.

- The fixture source draws a fictional face in memory with deterministic geometric shapes and shading. The tests use its BGR pixels, an in-memory PNG encoding, a blank frame and a widened pair of the portrait and its mirror. No external image, real subject or stored crop is used. [Fixture source](synthetic_faces.py)
- The actual CPU models returned `NO_FACE` for the blank frame and `MULTIPLE_FACES` for the pair. They detected the single portrait through both inputs and returned a 112 × 112 uint8 BGR aligned crop.
- Controlled detector outputs checked coordinate restoration for wide and tall frames, invalid PNG and BGR input, invalid face geometry and landmarks, and rejection of a flat crop by the blur check. A separate probe verified the native decoder pixel limit. Missing and same-size corrupt weights and an injected native failure returned `UNAVAILABLE`. A concurrent call was denied while the shared inference slot was occupied.

Run the isolated module before importing OpenCV elsewhere in the same process so the decoder's pixel limit is configured before codec initialization. The 57.1 checks remain part of the same suite.

## Focused Step 57.2 results

**Fourteen focused checks passed** on Python 3.11.9 with the verified CPU models and dependency pins. The suite includes the original six alignment checks and eight embedding and matching checks. The existing activation requirements provide the Step 52 fixture provider dependencies. The vision code does not import them.

- The pinned SFace model extracted from both inputs of the same procedural portrait. The test validated a finite, unit-normalized little-endian float32 payload containing 128 values in 512 bytes, and matched the repeat capture. Controlled inputs checked invalid shape, type, zeros and non-finite values, plus contention between extraction and detection on the same CPU slot.
- Synthetic candidates checked exact and adjacent score and margin values, distinct-subject ranking with duplicate templates, empty and over-cap sets, and malformed, incompatible and mixed-tenant sets. Successful results expose only the outcome and the isolated match subject. The test logs exclude scores, vectors and keys.
- The unchanged Step 52 encrypt-only provider sealed its existing basis-vector fixture with a disposable key. The test recovered the 512-byte payload from the 540-byte envelope and accepted it as a candidate. It also round-tripped an actual SFace payload from the procedural portrait through the same AES-256-GCM framing and authenticated metadata builder in the test harness. Changing the bound tenant failed authentication. No data was persisted and no decrypt operation was added to the provider.

Step 57.3 consolidates the evidence below.

## Step 57.3 consolidated acceptance and CPU benchmark

**Fifteen tests passed** on the pinned CPU environment. The suite reused the model, payload, Step 52 custody, tenant, admission and failure fixtures. The added complete-pipeline test used the real models for match, unknown and ambiguous outcomes and verified that invalid PNG input, a blank frame, a blurred face and multiple faces produced no embedding. Model loading checked both pinned ONNX sizes and SHA-256 digests. The environment passed `pip check`.

Run the benchmark in a fresh process after the setup above.

```powershell
& $visionPython -B -m tests.vision.benchmark_face_pipeline
```

- **Host** — AMD Ryzen 7 5800H, 8 cores and 16 logical processors, with 16,542,158,848 bytes of OS-reported RAM. Windows 11 Home x64, version 10.0.26300, build 26300.
- **Versions** — Python 3.11.9, OpenCV 4.13.0 from `opencv-python-headless` 4.13.0.92, NumPy 2.2.6, and Cryptography 46.0.7 for the custody test. Models were YuNet 2023mar and SFace 2021dec from the pinned OpenCV Zoo revision. [Model hashes and package pins](../../docs/TechStack.md#step-57-isolated-vision-baseline)
- **Inputs and timing** — The procedural portrait was encoded as a 640 × 480 PNG of 32,358 bytes. The candidate sets used one reference derived from that portrait and seeded in-memory synthetic distractors. Each size ran 10 warm-ups then 100 serial timed iterations with one inference slot and one OpenCV thread. The benchmark set OpenBLAS and OpenMP thread limits to one. Decode includes validation, detect includes letterboxing and coordinate and landmark checks, align includes crop quality checks, and match includes candidate validation and ranking. Candidate preparation stays outside the measured request. Each end-to-end percentile is computed from whole-run timings.
- **Cold model verification and loading** — **124.033 ms** for the first load in the benchmark process, including file reads and SHA-256 verification. Interpreter startup and OS cache flushing are outside this measurement.

Each latency cell shows **p50 / p95 in milliseconds**.

| Templates | Decode | Detect | Align | Embed | Match | End to end |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3.295 / 4.897 | 33.833 / 51.369 | 0.398 / 0.598 | 35.093 / 52.228 | 0.063 / 0.127 | 73.372 / 108.428 |
| 100 | 3.025 / 3.955 | 29.435 / 41.913 | 0.354 / 0.550 | 32.915 / 42.828 | 0.951 / 1.950 | 66.672 / 94.053 |
| 1000 | 3.024 / 3.866 | 29.751 / 41.333 | 0.340 / 0.537 | 32.642 / 43.540 | 8.791 / 18.311 | 74.598 / 106.034 |

The largest measured local end-to-end p95 was **108.428 ms**, below the **2,000 ms** NFR01 target. These measurements cover the synthetic CPU pipeline from encoded frame to match outcome. Production recognition accuracy, representative deployment capacity and sequence timing with external dependencies remain open. [NFR01](../../docs/Requirements.md#3-non-functional-requirements)

Submitted for Step 57 completion approval for development and isolated testing. Live biometric authorization, real enrollment, liveness and gate operation retain their separate release requirements.

## Focused Step 58.1 capture results

**23 tests passed** using the same pinned Python and CPU model environment. Run the suite with the existing `unittest discover` command above. Eight capture checks cover the new behavior alongside the 15 Step 57 regression tests.

- The adapter defaults to disabled. A mocked OpenCV handle verified local device selection, bounded resolution negotiation, frame reading and one release. The suite did not open a physical camera.
- Child-local fixtures reused the procedural portrait, a blank frame, a blurred portrait and the paired portrait. The real YuNet and SFace models retried the first two unsuitable frames and produced a normalized 512-byte embedding on the third. Tests verified the three-frame cap, immediate multiple-face rejection, and cleanup after invalid input, fixture exhaustion and a source error.
- Actual spawned children blocked separately during source open and frame read. Each timed out at the five-second budget, was reaped, and left the supervisor ready for another attempt. Cancellation discarded the in-flight result while a concurrent attempt received `BUSY`. A subsequent attempt succeeded.

The supervisor takes a trusted, spawn-compatible source factory and the verified model directory. Each attempt owns a new private pipe and a new child, with the process-wide admission slot held through reaping. A normal child closes its source before reporting. A forced stop relies on OS process teardown for handle cleanup. The child keeps frames and crops in memory and transmits only a bounded outcome and the embedding on success. The caller is a private Python harness. Subject authorization, sealing and persistence belong to 58.2.

## Step 59.2 recognition capture budget

The private recognition pipeline passes an absolute monotonic deadline into the existing three-frame capture supervisor. Enrollment uses the supervisor's original five-second capture budget. The recognition smoke check combines a database lock wait with a stalled synthetic frame to verify that capture uses the remaining time, and tests that a second recognition attempt receives `BUSY`. [Focused pipeline evidence](../database/README.md#step-592-recognition-pipeline-smoke-check)

## Step 59.3 recognition performance check

### Original per-attempt process baseline

Use the procedural portrait, pinned models and the integrated private entry point. Start a fresh reader and custody composition for each template count. Report readiness time and the first attempt separately. Each attempt includes a new supervised capture process and its model initialization. The benchmark times the unchanged custody dispatcher and scores with fixture-only instrumentation.

Use one recognition slot and one OpenCV thread. Seed 1, 100 and 1,000 eligible encrypted templates outside the measured interval. For each size run 10 warm-ups and 100 serial timed attempts. Measure p50 and p95 for capture and inference, database snapshot, custody decryption, matching, final database revalidation and complete requests. Include process and IPC costs incurred per attempt and record cold startup separately. Record hardware, OS, dependency and model versions, failures and busy outcomes. Compare the end-to-end p95 with the two-second NFR01 target. The isolated synthetic benchmark leaves calibration and representative production capacity pending. [Database acceptance](../database/README.md#step-593-consolidated-recognition-acceptance)

Run the disposable database harness with `-FacialRecognitionOnly -RecognitionConsolidated benchmark` through migration 0024. The fixture reports the median and the inclusive 95th percentile. End-to-end samples include every timed attempt, including failures. Stage percentiles use the attempts that reached the corresponding stage.

The benchmark host was Windows 11 Home x64 (10.0.26300, build 26300) with an AMD Ryzen 7 5800H (8 cores, 16 logical processors) and 16,154,452 KiB of OS-visible RAM. It used PostgreSQL 17.12, Python 3.11.9, OpenCV 4.13.0 (`opencv-python-headless` 4.13.0.92), NumPy 2.2.6, Cryptography 46.0.7, psycopg 3.3.3 and psycopg-pool 3.3.0. The pinned YuNet 2023mar and SFace 2021dec models used the existing OpenCV Zoo artifact hashes. OpenBLAS and OpenMP were limited to one thread. [Pinned artifacts](../../docs/TechStack.md#step-57-isolated-vision-baseline)

Each latency pair is **p50 / p95 in milliseconds**. Cold worker readiness and the first attempt are single measurements.

| Templates | Snapshot | Capture and inference | Custody IPC and work | Decrypt and validate | Score | Revalidate | End to end |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 4.155 / 5.804 | 1823.546 / 2217.326 | 1.084 / 1.368 | 0.124 / 0.154 | 0.110 / 0.147 | 4.720 / 6.565 | 1834.277 / 2229.572 |
| 100 | 12.105 / 37.164 | 1826.157 / 2327.632 | 5.342 / 7.029 | 1.767 / 2.712 | 1.032 / 1.752 | 8.236 / 32.849 | 1870.905 / 2377.298 |
| 1,000 | 65.933 / 290.763 | 1681.736 / 2239.328 | 28.978 / 51.587 | 11.253 / 22.239 | 7.773 / 13.996 | 32.770 / 244.276 | 1821.592 / 2586.842 |

| Templates | Cold worker readiness (ms) | First attempt (ms) | Timed matches |
|---:|---:|---:|---:|
| 1 | 2606.777 | 2565.429 | 100/100 |
| 100 | 2414.303 | 2746.664 | 100/100 |
| 1,000 | 1884.348 | 2578.351 | 100/100 |

The p95 exceeded the 2,000 ms NFR01 target by 230 ms, 377 ms and 587 ms, respectively. The capture stage includes spawning and loading models on each attempt and was the largest contributor. The 1- and 100-template groups used the serial baseline. The 1,000-template group used the corrected worker cleanup and a longer-lived disposable certificate. Production accuracy and capacity remain unverified. [NFR01](../../docs/Requirements.md#3-non-functional-requirements)

An initial overlapping run produced 99 matches and one timeout at one template and stopped at that group. Running acceptance separately resolved its transient failure. The first serial attempt completed the 1- and 100-template groups. At 1,000 templates it recorded 43 matches, five timeouts and 52 unavailable outcomes as the shared ten-minute camera certificate expired. That row is excluded from the valid-camera comparison. The harness now enrolls a fresh camera per size, and `-RecognitionConsolidated benchmark-1000` reproduces the individual rerun.

The first fresh-certificate rerun exposed a second failure. A timed-out custody exchange closed a process handle but left the closed worker registered, causing 100 unavailable timed attempts and a teardown error. Cleanup now detaches the worker before disposal and lets the stopped peer unblock the pending exchange before closing the local pipe. A later run with that correction reached 54 matches and two timeouts before 44 unavailable outcomes during a host interruption that advanced the clock past the short-lived certificate. The final 1,000-template rerun uses a one-day certificate issued by the disposable test CA. Existing fixture defaults remain ten minutes.

### Preinitialized capture worker rerun

Repeat `-FacialRecognitionOnly -RecognitionConsolidated benchmark` through migration 0024. Use the same procedural portrait, candidate sizes, single slot, one OpenCV/OpenBLAS/OpenMP thread, 10 warm-ups and 100 serial timed attempts per size. Cold startup covers spawning all private workers, verifying the pinned artifact bytes and initializing the first native model pair. A capture attempt uses a fresh source and an unused native model pair. It discards both after use. Subsequent attempts initialize a fresh native pair from verified bytes already in the worker. The timed capture stage includes that initialization. The run holds no database lock during capture or scoring.

The serial rerun used the same AMD Ryzen 7 5800H host (8 cores, 16 logical processors, 16,154,452 KiB OS-visible RAM), Windows 11 Home build 26300, PostgreSQL 17.12, Python 3.11.9, OpenCV 4.13.0, NumPy 2.2.6, psycopg 3.3.3 and pinned YuNet 2023mar and SFace 2021dec models.

Each latency pair is **p50 / p95 in milliseconds**. All 100 timed attempts per size contribute to the totals.

| Templates | Snapshot | Capture and inference | Custody IPC and work | Decrypt and validate | Score | Revalidate | End to end |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 5.514 / 10.101 | 280.950 / 389.182 | 1.043 / 1.445 | 0.127 / 0.206 | 0.115 / 0.186 | 5.748 / 8.472 | 293.098 / 401.892 |
| 100 | 11.146 / 38.105 | 200.568 / 297.005 | 4.291 / 6.537 | 1.521 / 2.470 | 0.968 / 1.512 | 7.921 / 34.598 | 226.601 / 345.291 |
| 1,000 | 80.138 / 107.056 | 230.563 / 311.593 | 35.270 / 47.264 | 14.062 / 18.059 | 9.431 / 12.960 | 39.813 / 51.001 | 388.065 / 489.273 |

| Templates | Cold worker readiness (ms) | First attempt (ms) | Timed matches | Timed failures |
|---:|---:|---:|---:|---:|
| 1 | 2454.110 | 211.275 | 100 | 0 |
| 100 | 7741.600 | 323.016 | 100 | 0 |
| 1,000 | 1874.055 | 331.718 | 100 | 0 |

All three groups met the isolated two-second p95 target. The largest p95 was 489.273 ms, compared with 2,586.842 ms in the original run. The 100-template group had the slowest one-off cold readiness at 7.742 s, within the eight-second startup bound. Cold startup is outside the admitted-attempt timings. Isolated measurements leave production calibration and capacity open. [NFR01](../../docs/Requirements.md#3-non-functional-requirements)

## Step 60.2 serial liveness benchmark

Use the Step 59 disposable PostgreSQL benchmark command through 0024 with `-FacialRecognitionOnly -RecognitionConsolidated benchmark`. The private entry point now requires the randomized head-turn challenge. Synthetic frames respond to the trusted prompt without human response time. Use one inference slot, one OpenCV thread and one OpenMP/OpenBLAS thread. The harness uses 10 warm-ups and 100 timed attempts at each size and reports all warm-up and timed outcomes separately. The capture stage includes challenge evaluation, all three frame reads, detection and final-frame inference. Compare that stage against the Step 59 preinitialized capture stage to estimate observed challenge overhead. Differences between runs include machine variation.

The serial run used the same Ryzen 7 5800H Windows 11 host, Python 3.11.9, OpenCV 4.13.0, NumPy 2.2.6, psycopg 3.3.3, PostgreSQL 17.12 and pinned YuNet 2023mar and SFace 2021dec models as the Step 59 baseline.

Each pair is **p50 / p95 in milliseconds**.

| Templates | Snapshot | Challenge, capture and inference | Custody IPC and work | Decrypt and validate | Score | Revalidate | End to end |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 9.420 / 11.750 | 636.851 / 780.962 | 1.714 / 2.199 | 0.201 / 0.276 | 0.177 / 0.238 | 9.977 / 12.128 | 658.440 / 803.404 |
| 100 | 23.127 / 30.064 | 607.138 / 709.022 | 9.651 / 13.059 | 3.442 / 5.320 | 2.106 / 3.512 | 15.673 / 20.789 | 655.417 / 761.921 |
| 1,000 | 158.013 / 218.074 | 625.898 / 827.707 | 71.437 / 119.351 | 29.325 / 52.132 | 19.436 / 36.304 | 78.920 / 115.297 | 946.372 / 1235.847 |

| Templates | Cold readiness (ms) | First attempt (ms) | Warm-up matches | Timed matches | Other timed outcomes |
|---:|---:|---:|---:|---:|---:|
| 1 | 4517.146 | 687.031 | 10 | 100 | 0 |
| 100 | 4262.726 | 921.561 | 10 | 100 | 0 |
| 1,000 | 3843.705 | 1024.155 | 10 | 100 | 0 |

Against the optimized Step 59 baseline, observed added capture-stage p50/p95 was **355.901/391.780 ms**, **406.570/412.017 ms** and **395.335/516.114 ms** at the three sizes. End-to-end p95 rose from 401.892 to 803.404 ms, 345.291 to 761.921 ms and 489.273 to 1235.847 ms. All groups met the isolated two-second NFR01 target. These synthetic timings leave human response time, production capacity, calibration and real-world presentation-attack validation open.

### Step 153 — Facial recognition accuracy testing

At 0.363 the 0.05 gap passes, a smaller gap suppresses identity and a below-threshold tie is unknown. The invented ten-trial example counted five of six enrolled attempts as rejections including one wrong identity, and one of four unknown attempts as a false acceptance. These are accounting fixtures only. No threshold change or measured human accuracy. Preserve Step 81 and 82 prerequisites and representative independent evaluation.

Pinned Python 3.11 unittest ran test_accuracy_accounting, adjacent float boundaries, duplicate-subject ranking and test_physical_pilot. Seven methods passed in 0.004 s, including a rerun with a distinct maximum for the 20-trial p95 check. Five joint score cases and five aggregate cohorts covered undefined denominators, false rejects, false accepts, wrong identities, non-decisions and nearest-rank timings. No real observations.

### Step 154 — Anti-spoofing testing

The pipeline test uses a controlled clock, synthetic IPC replies and recording services without a database or hardware. Reuse `359b6b5` for suppressed custody, real worker cleanup and zero decisions or commands, `fae5f3a` for transaction binding and `169d026` for feedback. Synthetic geometry cannot establish presentation-attack accuracy, human usability or trusted capture.

Pinned CPU vision environment, unittest test_head_turn. All six methods passed in 0.504 s on the final rerun. Tested both directions at and beyond displacement 0.11, overlap 0.50, eye-span ratio 0.75 and return delta 0.12, including discontinuity against each preceding observation. Cancellation and five-second equality each discarded the worker channel. Replaying the prior reply during a fresh attempt produced no identity, matching or authorization calls. Each new correctly bound control reached both workers once.

### Step 155 — Mixed recognition workload

See the [mixed load results](../database/README.md#step-155--performance-and-load-testing). One inference slot and thread, 1,000 encrypted synthetic templates. All 10 warm-ups and 100 timed attempts matched. Timed p50/p95/max were 629.920/1,071.045/1,388.541 ms. The separate overlap returned one match and one immediate BUSY. These measurements exclude human reaction and browser rendering.
