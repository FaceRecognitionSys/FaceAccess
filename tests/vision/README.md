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

## Step 59.3 planned recognition performance check

Reuse the procedural frames, pinned models and existing Step 57 threshold and ambiguity cases. Check distinct-subject ranking, capture rejection, timeout and cleanup through the integrated private entry point. These checks are pending implementation.

Use one recognition slot and one OpenCV thread. Seed 1, 100 and 1,000 eligible encrypted templates outside the measured interval. For each size run 10 warm-ups and 100 serial timed attempts. Measure p50 and p95 for capture and inference, database snapshot, custody decryption, matching, final database revalidation and complete requests. Include process and IPC costs incurred per attempt and record cold startup separately. Record hardware, OS, dependency and model versions, failures and busy outcomes. Compare the end-to-end p95 with the two-second NFR01 target. The isolated synthetic benchmark leaves calibration and representative production capacity pending. [Database acceptance plan](../database/README.md#step-593-planned-recognition-acceptance)
