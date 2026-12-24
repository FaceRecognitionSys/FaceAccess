"""Trial geometry for the isolated RGB challenge. This is a continuity heuristic."""

from dataclasses import dataclass, field
from math import hypot

HEAD_TURN_POLICY = "head-turn-v1"
_NEUTRAL = 0.10
_TURN = 0.14
_DELTA = 0.11
_OVERLAP = 0.50
_MIN_SCALE = 0.75
_RETURN_DELTA = 0.12


@dataclass(frozen=True, repr=False)
class HeadObservation:
    box: tuple[float, float, float, float]
    eye_span: float
    pose: float = field(repr=False)

    @classmethod
    def from_face(cls, face):
        x1, y1, x2, y2, nx, ny = map(float, face[4:10])
        if x2 < x1:
            x1, y1, x2, y2 = x2, y2, x1, y1
        dx, dy = x2-x1, y2-y1
        span = hypot(dx, dy)
        x, y, w, h = map(float, face[:4])
        if not (dx >= .20*w and abs(dy) <= .35*dx and ny > (y1+y2)/2):
            return None
        # Signed nose displacement on the eye axis, in units of interocular distance.
        pose = ((nx-(x1+x2)/2)*dx + (ny-(y1+y2)/2)*dy)/(span*span)
        return cls((x, y, w, h), span, pose) if abs(pose) <= .80 else None

    @property
    def neutral(self):
        return abs(self.pose) <= _NEUTRAL

    def continuous_with(self, other):
        x, y, w, h = self.box
        ox, oy, ow, oh = other.box
        overlap = (max(0, min(x+w, ox+ow)-max(x, ox)) *
                   max(0, min(y+h, oy+oh)-max(y, oy)))
        return (overlap >= _OVERLAP*(w*h+ow*oh-overlap)
                and min(self.eye_span, other.eye_span) >= _MIN_SCALE*max(self.eye_span, other.eye_span))


def turn_status(baseline, turn, direction):
    if not baseline.continuous_with(turn):
        return "INCONCLUSIVE"
    sign = 1 if direction == "RIGHT" else -1
    pose, change = sign*turn.pose, sign*(turn.pose-baseline.pose)
    if pose >= _TURN and change >= _DELTA:
        return "DIRECTED"
    if pose <= -_TURN and change <= -_DELTA:
        return "SUSPECTED_PRESENTATION_ATTACK"
    return "INCONCLUSIVE"


def has_neutral_return(baseline, turn, returned):
    return (returned.neutral and abs(returned.pose-baseline.pose) <= _RETURN_DELTA
            and baseline.continuous_with(returned) and turn.continuous_with(returned))
