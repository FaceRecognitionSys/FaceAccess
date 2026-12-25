"""Explicit Windows camera identity and capture check. Emits numeric diagnostics only."""

import argparse
import json
from functools import partial
from multiprocessing import get_context
from pathlib import Path
from signal import SIGINT, signal
from threading import Event, Timer
from time import monotonic

from .capture_supervisor import CaptureOutcome, CaptureResult, CaptureSupervisor
from .frame_capture import LocalCameraSource, select_windows_camera, windows_cameras

import cv2


def sample(metrics, source, _load_pipeline, deadline):
    metrics[6] = 0
    source.open()
    metrics[6] = 1
    metrics[:3] = (*source.dimensions, source.open_ms)
    for index in range(3):
        if monotonic() >= deadline:
            return CaptureResult(CaptureOutcome.TIMED_OUT)
        frame = source.read()
        del frame
        metrics[3+index] = source.read_ms
        metrics[6] = index+2
    return CaptureResult(CaptureOutcome.PROBED)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="Enumerate devices without opening them")
    mode.add_argument("--probe", metavar="SELECTION", help="Open the selected camera pointed at a non-person target")
    parser.add_argument("--repeat", type=int, choices=range(1, 21), default=1)
    parser.add_argument("--cancel-after-ms", type=int, choices=(500, 750, 1000),
                        help="Exercise cancellation of one attended probe")
    args = parser.parse_args()
    if args.cancel_after_ms and (args.list or args.repeat != 1):
        parser.error("Timed cancellation requires a single probe")
    try:
        if args.list:
            print(json.dumps([{"name": camera.name, "selection": camera.selection,
                               "backend": cv2.videoio_registry.getBackendName(camera.backend)}
                              for camera in windows_cameras()]))
            return 0
        selected = select_windows_camera(args.probe)
    except (OSError, ImportError):
        print("The optional camera dependency or selected device is unavailable.")
        return 1
    cancel = Event()
    previous = signal(SIGINT, lambda *_: cancel.set())
    metrics = get_context("spawn").RawArray("d", 7)
    supervisor = CaptureSupervisor(partial(LocalCameraSource, selected, enabled=True), Path("."),
                                   capture_mode=partial(sample, metrics))
    try:
        for _ in range(args.repeat):
            metrics[:] = [-1]*7
            started = monotonic()
            timer = Timer(args.cancel_after_ms/1000, cancel.set) if args.cancel_after_ms else None
            if timer is not None:
                timer.start()
            try:
                result = supervisor.capture(cancel)
            finally:
                if timer is not None:
                    timer.cancel()
                    timer.join()
            output = {"outcome": result.outcome.value, "elapsed_ms": round((monotonic()-started)*1000, 1)}
            if result.outcome is CaptureOutcome.PROBED:
                output.update(width=int(metrics[0]), height=int(metrics[1]), open_ms=round(metrics[2], 1),
                              read_ms=[round(value, 1) for value in metrics[3:6]],
                              backend=cv2.videoio_registry.getBackendName(selected.backend))
            elif result.outcome in {CaptureOutcome.UNAVAILABLE, CaptureOutcome.TIMED_OUT, CaptureOutcome.CANCELLED}:
                output["last_phase"] = ("worker_start", "camera_open", "camera_opened", "read_1", "read_2", "read_3")[int(metrics[6])+1]
            print(json.dumps(output), flush=True)
            if cancel.is_set() or result.outcome is not CaptureOutcome.PROBED:
                return 1
        return 0
    finally:
        signal(SIGINT, previous)


if __name__ == "__main__":
    raise SystemExit(main())
