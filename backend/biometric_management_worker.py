"""Restricted consent and biometric administration workers."""

import base64
from uuid import UUID, uuid4

from .activation_crypto import VerificationUnavailable


class BiometricAdministration:
    def __init__(self, db, admission, custody, source):
        self.db, self.admission, self.custody, self.source = db, admission, custody, source

    def __call__(self, operation, *, org, sid, actor, expires, user_id, **fields):
        with self.admission.reserve("bio_admin", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            binding = (org, sid, actor, expires)
            if operation in ("consents/list", "templates/list"):
                return self.db.call("admin_biometric_list", *binding, operation.split("/")[0], user_id, fields["after"])
            request = UUID(fields["request_id"])
            if operation == "templates/enroll":
                consent, template_binding = fields["consent_id"], uuid4()
                sealed = self.custody.call("seal", org=org, user=user_id, consent=consent, binding=str(template_binding),
                                           fixture=fields["fixture"])
                return self.db.call("admin_biometric_template", *binding, "enroll", request, user_id,
                                    consent, None, None, template_binding, base64.b64decode(sealed["envelope"], validate=True),
                                    sealed["key_ref"])
            if operation == "templates/remove":
                return self.db.call("admin_biometric_template", *binding, "remove", request, user_id, None,
                                    fields["template_id"], fields["expected_revision"], None, None, None)
            raise VerificationUnavailable("Biometric operation denied")


class BiometricConsent:
    def __init__(self, db, admission, source):
        self.db, self.admission, self.source = db, admission, source

    def __call__(self, operation, *, org, user, request_id, evidence_id, consent_id=None, policy_version=None):
        if operation not in ("grant", "renew", "withdraw"):
            raise VerificationUnavailable("Consent operation denied")
        with self.admission.reserve("bio_consent", self.source, org, report_unavailable=True) as admitted:
            if not admitted:
                return {"admitted": False}
            return self.db.call("apply_biometric_consent", org, user, UUID(request_id), UUID(evidence_id),
                                operation, consent_id, policy_version)
