# Isolated Step 57 vision checks

Run from the repository root in a dedicated Python 3.11 Windows x64 CPU environment. [Pinned artifacts and notices](../../docs/TechStack.md#step-57-isolated-vision-baseline)

```powershell
$vision = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision'
py -3.11 -m venv (Join-Path $vision 'cpython311-win64')
$visionPython = Join-Path $vision 'cpython311-win64\Scripts\python.exe'
& $visionPython -m pip install --only-binary=:all: --require-hashes -r backend/requirements-vision-win64.txt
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

Run the isolated module before importing OpenCV elsewhere in the same process so the decoder's pixel limit is configured before codec initialization. The tests exercise detection and alignment. Embedding extraction and matching belong to Step 57.2, and consolidated latency measurement belongs to 57.3.
