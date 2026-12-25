# Windows camera verification

Step 81 adds a local diagnostic and a verified Windows frame source. The browser demo remains synthetic by default. Use the pinned Windows Python and OpenCV environment in the [vision setup](../tests/vision/README.md). In that environment import the small camera enumeration wheel independently from OpenCV to retain the pinned headless build. [Wheel and published hash](https://pypi.org/project/cv2-enumerate-cameras/1.4.0/)

```powershell
$cameraPython = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\cpython311-win64\Scripts\python.exe'
& $cameraPython -m pip install --no-deps --only-binary=:all: --require-hashes -r backend/camera-requirements-win64.txt
& $cameraPython -B -m backend.camera_check --list
```

Enumeration leaves the camera closed. Prefer the integrated webcam. The diagnostic uses Media Foundation when the OpenCV build supports it, otherwise DirectShow. Use only one video endpoint in the selected backend. Close other camera apps, disconnect external and virtual cameras, and use Windows Settings to verify that desktop apps have camera access. Record the friendly name, OS version and backend. Keep the printed selection value on the test machine. The selection binds an enumerated device path to its backend and index and fails closed on duplicate endpoints, missing identity or a changed mapping. OpenCV opens an indexed camera, so this check assumes a trusted Windows host and supplies no hardware attestation. [Microsoft camera driver guidance](https://learn.microsoft.com/windows-hardware/drivers/stream/usb-video-class-driver-overview)

Point the camera at a printed chart or wall. Exclude people and reflections from view before opening the privacy shutter. Run the commands below with the selection value from the same local listing. Neither command stores frames or runs face inference. Each report contains the negotiated dimensions, open latency, three read latencies and total elapsed time. Keep only the numeric data and a redacted environment description.

```powershell
& $cameraPython -B -m backend.camera_check --probe '<local selection>'
& $cameraPython -B -m backend.camera_check --probe '<local selection>' --repeat 10
```

Verify the following in the same controlled setting:

1. Record the first attempt and all ten repeat outcomes, selected dimensions, open/read latency and total time. Check that the camera indicator goes off between runs and Windows Camera can reopen the same device afterward.
2. Try an invalid selection. Disable desktop camera access temporarily or exercise a closed privacy shutter if it prevents usable capture, then verify safe failure and restore the setting. Try with a camera app that holds an exclusive handle if the driver supports exclusive access. Record shared-driver behavior if Windows permits both apps.
3. Disconnect an external webcam during a run, or disable the integrated camera in Windows Device Manager if practical. Confirm the active probe stops with no successful late result. Restore the device, repeat enumeration, and explicitly select it again. Confirm recovery in a new attempt.
4. Cancel a repeated run with Ctrl+C. Check that the child exits and the camera can reopen. The automated suite uses mock camera handles and synthetic stalls to cover denied frames, enforced process termination and non-queuing admission.

Windows and Media Foundation both enumerated `USB2.0 HD UVC WebCam` on the development host. Its index was 0 and an identity path was available. The capture test requires an operator to verify the scene is clear of people and to observe the camera indicator, restart and timing behavior. Physical open/read and recognition latency are pending.

### Attended attempt

The first Media Foundation probe returned `UNAVAILABLE` after 422 ms on Windows build 26300 with OpenCV 4.13.0. The operator saw no indicator flash and confirmed camera privacy settings were enabled. A retry stopped at `camera_open` after 500 ms. OpenCV debug output reproduced the failure in 469 ms and identified the unavailable Media Foundation backend. The pinned build reported DirectShow support. The selection now includes the available backend and each probe verifies that the actual handle uses it.

The first DirectShow attempt timed out safely after 5,016 ms. A fresh process opened the `USB2.0 HD UVC WebCam` at **640 × 480** in 938 ms, completed its three reads in 187, 0 and 15 ms as reported by the diagnostic, and exited after 2,297 ms. Ten further processes each opened at the same resolution, acquired three frames, and closed. Whole-probe latency includes supervision, process startup, identity checks and cleanup. The timer precision does not measure frame age or recognition latency.

| Repeat | Open (ms) | Three reads (ms) | Total (ms) |
|---:|---:|---|---:|
| 1 | 688 | 172, 31, 63 | 1,796 |
| 2 | 703 | 250, 63, 62 | 1,907 |
| 3 | 672 | 235, 47, 62 | 1,937 |
| 4 | 719 | 234, 63, 62 | 1,906 |
| 5 | 672 | 234, 62, 63 | 1,875 |
| 6 | 688 | 250, 62, 63 | 1,922 |
| 7 | 672 | 235, 62, 63 | 1,907 |
| 8 | 657 | 250, 62, 63 | 1,890 |
| 9 | 625 | 250, 62, 63 | 1,766 |
| 10 | 625 | 250, 63, 62 | 1,844 |

The diagnostic rejected an invalid selection with exit status 1. `--cancel-after-ms 750` exercised the same cancellation event as Ctrl+C and returned `CANCELLED` at `camera_open` after 781 ms. After the supervisor reaped the child, a fresh probe reopened at 640 × 480 and succeeded in 2,140 ms. This verifies recovery after interruption without a restart. The successful repeat checks establish reopen behavior without relying on camera-indicator observations. Windows Camera app preview, the live denied-permission and exclusive-handle checks, and a Device Manager disable/restore were not exercised. The desktop permissions were left enabled and the process lacked administrator rights. The automated suite covers simulated source loss, cancellation and timeout. No image files were produced and no recognition or enrollment ran.

All 37 vision tests passed with the pinned environment and `python -B -m unittest discover -s tests/vision`. The first regression run exposed an import-order issue that bypassed OpenCV's image-size initialization. The import order was corrected and the full suite rerun.
