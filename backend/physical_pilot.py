"""Local-only consent and reporting boundaries for the physical recognition pilot."""

from collections import Counter
from datetime import datetime, timedelta, timezone
from math import ceil
from time import sleep
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from .frame_capture import LocalCameraSource


Alias = Annotated[str, StringConstraints(pattern=r"^pilot-[a-z0-9]{1,16}$")]


class PilotParticipant(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    alias: Alias
    password_hash: str = Field(min_length=50, max_length=255, pattern=r"^\$argon2id\$", repr=False)
    consent_reference: str = Field(min_length=1, max_length=100, repr=False)
    enroll: bool
    validate_recognition: bool


class PilotApproval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True)
    scope: Literal["ISOLATED_REAL_FACE_PILOT"]
    management_reference: str = Field(min_length=1, max_length=100, repr=False)
    institutional_reference: str = Field(min_length=1, max_length=100, repr=False)
    camera_verification_reference: str = Field(min_length=1, max_length=100, repr=False)
    expires_at: datetime
    selection: str = Field(pattern=r"^[a-f0-9]{64}$", repr=False)
    participants: list[PilotParticipant] = Field(min_length=2, max_length=12, repr=False)

    def check(self):
        now = datetime.now(timezone.utc)
        if self.expires_at.tzinfo is None or not now < self.expires_at <= now+timedelta(hours=4):
            raise ValueError("Pilot approval must expire within four hours")
        participants = self.participants
        if (len({item.alias for item in participants}) != len(participants)
                or len({item.consent_reference for item in participants}) != len(participants)
                or not any(item.enroll and item.validate_recognition for item in participants)
                or not any(not item.enroll and item.validate_recognition for item in participants)):
            raise ValueError("Distinct enrollment and unknown-subject participants are required")


class PilotCamera(LocalCameraSource):
    def __init__(self, selection, expires_at):
        super().__init__(selection, enabled=True)
        self._expires = expires_at

    def _verify_device(self):
        if datetime.now(timezone.utc) >= self._expires:
            raise OSError("Pilot approval has expired")
        super()._verify_device()


class LocalHeadTurn(PilotCamera):
    """Render the fresh direction in the trusted console without sending frames to a UI."""

    def __init__(self, selection, expires_at):
        super().__init__(selection, expires_at)
        self._reads = 0
        self._prompted = False

    def prompt(self, direction):
        if self._reads != 1 or self._prompted or direction not in {"LEFT", "RIGHT"}:
            raise OSError("Unexpected local challenge")
        self._prompted = True
        print(f"Turn toward your {direction.lower()} now.", flush=True)

    def read(self):
        if self._reads == 1:
            if not self._prompted:
                raise OSError("Local challenge prompt is unavailable")
            sleep(.75)
        elif self._reads == 2:
            print("Face the camera again.", flush=True)
            sleep(.75)
        self._reads += 1
        return super().read()


class PilotMeasurements:
    """Record ground-truth categories and latency without identities, scores or frames."""

    def __init__(self):
        self._outcomes = Counter()
        self._latencies = []

    def record(self, expected, outcome, correct, milliseconds):
        self._outcomes[expected, outcome] += 1
        if expected == "ENROLLED" and correct:
            self._outcomes[expected, "CORRECT"] += 1
        self._latencies.append(milliseconds)

    def report(self):
        counts = self._outcomes
        enrolled = sum(count for (group, outcome), count in counts.items() if group == "ENROLLED" and outcome != "CORRECT")
        unknown = sum(count for (group, _), count in counts.items() if group == "UNKNOWN")
        wrong_identity = counts["ENROLLED", "MATCH"] - counts["ENROLLED", "CORRECT"]
        timings = sorted(self._latencies)
        correct = counts["ENROLLED", "CORRECT"] + counts["UNKNOWN", "UNKNOWN"]
        return {"enrolled_trials": enrolled, "unknown_trials": unknown,
                "false_rejects": enrolled-counts["ENROLLED", "CORRECT"] if enrolled else None,
                "false_accepts": counts["UNKNOWN", "MATCH"] if unknown else None,
                "wrong_identity_matches": wrong_identity, "correct_matches": counts["ENROLLED", "CORRECT"],
                "correct_unknowns": counts["UNKNOWN", "UNKNOWN"],
                "correct_rate": round(correct/(enrolled+unknown), 4) if enrolled+unknown else None,
                "outcomes": {f"{group}:{outcome}": count for (group, outcome),count in sorted(counts.items())
                             if outcome != "CORRECT"},
                "p50_ms": round(timings[ceil(.50*len(timings))-1], 1) if timings else None,
                "p95_ms": round(timings[ceil(.95*len(timings))-1], 1) if timings else None}
