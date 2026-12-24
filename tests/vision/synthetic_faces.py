"""Procedural fictional portrait for isolated detection tests."""

import cv2
import numpy as np


def portrait() -> np.ndarray:
    frame = np.full((480, 640, 3), (130, 137, 143), dtype=np.uint8)
    x, y = np.meshgrid(np.arange(640), np.arange(480))

    def ellipse(center, axes, color, angle=0, thickness=-1):
        cv2.ellipse(frame, center, axes, angle, 0, 360, color, thickness, cv2.LINE_AA)

    ellipse((320, 511), (155, 95), (51, 70, 85))
    ellipse((320, 394), (46, 68), (106, 145, 186))
    ellipse((218, 260), (19, 33), (109, 153, 199), -8)
    ellipse((422, 260), (19, 33), (91, 132, 173), 8)
    ellipse((222, 265), (9, 21), (86, 114, 164))
    ellipse((418, 265), (9, 21), (75, 105, 151))

    # An oval with a tapered jaw and fixed left-side lighting.
    jaw_width = 108 * (1 - .19 * np.clip((y-245)/123, 0, 1))
    head = ((x-320)/jaw_width)**2 + ((y-232)/142)**2
    light = 33*np.sqrt(np.maximum(1-head, 0)) - .18*(x-320)
    light -= 18*np.exp(-(((x-273)/30)**2+((y-231)/15)**2))
    light -= 20*np.exp(-(((x-367)/30)**2+((y-231)/15)**2))
    colors = np.stack([109+light, 149+light, 193+light], axis=-1)
    mask = head <= 1
    frame[mask] = np.clip(colors[mask], 0, 255).astype(np.uint8)

    ellipse((320, 153), (105, 73), (36, 44, 56))
    cv2.fillPoly(frame, [np.array([(218, 204), (222, 140), (254, 104), (327, 102),
                                  (379, 120), (421, 162), (421, 210), (400, 173),
                                  (371, 152), (348, 150), (321, 162), (277, 177), (241, 177)])],
                 (36, 44, 56), cv2.LINE_AA)
    for eye in (274, 366):
        cv2.polylines(frame, [np.array([(eye-26, 217), (eye-13, 210), (eye+5, 210), (eye+24, 217)])],
                      False, (53, 64, 78), 5, cv2.LINE_AA)
        ellipse((eye, 234), (24, 9), (108, 128, 160))
        ellipse((eye, 233), (21, 7), (217, 219, 220))
        ellipse((eye, 234), (7, 8), (49, 76, 89))
        ellipse((eye, 234), (4, 5), (22, 27, 30))
        ellipse((eye-2, 231), (2, 2), (227, 230, 230))
        cv2.polylines(frame, [np.array([(eye-21, 233), (eye-11, 226), (eye+10, 226), (eye+21, 232)])],
                      False, (56, 70, 86), 2, cv2.LINE_AA)
    ellipse((330, 266), (10, 31), (127, 165, 209), -12)
    ellipse((320, 281), (19, 10), (118, 147, 197))
    ellipse((309, 286), (5, 3), (73, 88, 127))
    ellipse((331, 286), (5, 3), (73, 88, 127))
    ellipse((320, 319), (28, 9), (105, 119, 176))
    cv2.polylines(frame, [np.array([(294, 318), (306, 320), (320, 321), (335, 320), (346, 318)])],
                  False, (74, 84, 132), 2, cv2.LINE_AA)
    return frame


def turned_portrait(direction: str) -> np.ndarray:
    """Deform the procedural fixture to exercise the signed landmark contract."""
    frame = portrait()
    x, y = np.meshgrid(np.arange(frame.shape[1], dtype=np.float32), np.arange(frame.shape[0], dtype=np.float32))
    sign = 1 if direction == "RIGHT" else -1
    shift = sign*65*np.exp(-((x-320)/73)**2-((y-265)/56)**2)
    return cv2.remap(frame, x-shift, y, cv2.INTER_LINEAR)


def challenge_frames(baseline=portrait, turn=turned_portrait, recenter=portrait):
    return baseline, turn, recenter
