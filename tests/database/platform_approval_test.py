"""Run from repository root with the isolated integration interpreter."""
from dataclasses import replace
from time import time
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from backend.platform_approval import Change, check_pair


def test_pair():
    operator, reviewer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    keys = dict(operator_key=operator.public_key(), reviewer_key=reviewer.public_key())
    user, peer = uuid4(), uuid4()
    now = int(time())
    for action, reason in (("suspend", "security_hold"), ("reactivate", "hold_cleared"), ("delete", "tenant_closed")):
        change = Change(1, action, "revision", reason, uuid4())

        def sign(key, subject, purpose, expiry=now+30):
            return jwt.encode(dict(change.claims(), sub=str(subject), purpose=purpose, exp=expiry,
                                   iat=now-1, mfa_at=now-2, iss="isolated-platform", aud="platform-lifecycle"),
                              key, algorithm="EdDSA")

        first = sign(operator, user, "operate")
        second = sign(reviewer, peer, "review")
        assert check_pair(change, first, second, **keys)
        for wrong in (replace(change, organization=2), replace(change, request_id=uuid4()), replace(change, revision="later")):
            assert not check_pair(wrong, first, second, **keys)
        for invalid in (sign(reviewer, user, "review"), sign(reviewer, peer, "review", now),
                        sign(operator, peer, "review"), sign(reviewer, peer, "operate")):
            assert not check_pair(change, first, invalid, **keys)


def test_legacy_delivery_closed():
    from unittest.mock import Mock, patch
    from backend.activation_crypto import VerificationUnavailable
    from backend.activation_handoff import Appointment, ApprovalRequest, IndependentApproval, EnrollmentReceiver
    from backend import lifecycle_authority

    appointment = Appointment(uuid4(),uuid4(),uuid4(),1,2,uuid4(),uuid4())
    evidence, delivery = Mock(), Mock()
    evidence.appointment.return_value = appointment
    issuer = IndependentApproval(evidence,delivery)
    receiver = EnrollmentReceiver(Mock(authority="enrollment"),issuer,None)
    with patch.object(lifecycle_authority,"_COHORT",{1:1}):
        for operation, args in (
            (issuer.verify,("enroll",ApprovalRequest(appointment.reference,uuid4(),uuid4()))),
            (issuer.send,(appointment,"activation",uuid4(),"unused")),
            (receiver.install,(bytes(32),appointment)),
        ):
            try:
                operation(*args)
                raise AssertionError("Unfenced delivery path")
            except VerificationUnavailable:
                pass
    evidence.consume_approvals.assert_not_called()
    delivery.send.assert_not_called()
    assert not receiver._grants


if __name__ == "__main__":
    test_pair()
    test_legacy_delivery_closed()
    print("121 platform signature preflight passed")
