# Windows camera verification

Step 81 adds a local diagnostic and a verified Media Foundation frame source. The browser demo remains synthetic by default. Use the pinned Windows Python and OpenCV environment in the [vision setup](../tests/vision/README.md). In that environment import the small camera enumeration wheel independently from OpenCV to retain the pinned headless build. [Wheel and published hash](https://pypi.org/project/cv2-enumerate-cameras/1.4.0/)

```powershell
$cameraPython = Join-Path $env:LOCALAPPDATA 'FaceAccess\vision\cpython311-win64\Scripts\python.exe'
& $cameraPython -m pip install --no-deps --only-binary=:all: --require-hashes -r backend/camera-requirements-win64.txt
& $cameraPython -B -m backend.camera_check --list
```

Enumeration leaves the camera closed. Prefer the integrated webcam. Use only one Media Foundation video endpoint during the probe. Close other camera apps, disconnect external and virtual cameras, and use Windows Settings to verify that desktop apps have camera access. Record the friendly name, OS version and backend. Keep the printed selection value on the test machine. The selection binds an enumerated device path to its backend index and fails closed on duplicate endpoints, missing identity or a changed mapping. OpenCV opens an indexed camera, so this check assumes a trusted Windows host and supplies no hardware attestation. [Microsoft camera driver guidance](https://learn.microsoft.com/windows-hardware/drivers/stream/usb-video-class-driver-overview)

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

After operator confirmation, the first diagnostic returned `UNAVAILABLE` in **422.0 ms** on Windows build 26300 with OpenCV 4.13.0. It returned no frame, resolution or open/read timings, so 422.0 ms is the elapsed failed attempt, not successful capture latency. Windows continued to report the device as `OK`, and the queried desktop camera privacy settings returned `Allow`. The cause of the failed probe and the operator's camera-indicator observation are pending. The diagnostic now reports the last reached phase on an unavailable result. All 36 automated vision tests passed, including a regression that checks the three-frame numeric report and absence of image payload. A fresh attended confirmation is required before retrying. Repeat capture, cancellation, camera release and recovery have no physical evidence yet.
