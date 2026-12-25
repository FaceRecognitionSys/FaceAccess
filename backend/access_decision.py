"""Isolated terminal access decision contracts and restricted worker."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from .activation_crypto import VerificationUnavailable
from .user_management_api import Correlation


class AccessDecisionRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    attempt_id: Correlation
    request_id: Correlation


class AccessDecisionRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    result: Literal["GRANTED", "DENIED"]
    decision_id: Correlation


class TerminalAccessDecision:
    def __init__(self, db, admission, source, *, simulated_commands=False):
        self.db, self.admission, self.source = db, admission, source
        self.routine = "authorize_terminal_access_with_simulated_command" if simulated_commands else "authorize_terminal_access"

    def __call__(self, operation, *, org, device, fingerprint, certificate_expiry, attempt_id, request_id):
        if operation != "access_decision":
            raise VerificationUnavailable("Terminal decision operation denied")
        with self.admission.reserve(operation, self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self.db.call(self.routine, org, device, bytes.fromhex(fingerprint),
                                datetime.fromisoformat(certificate_expiry), UUID(attempt_id), UUID(request_id))
