"""Isolated recognition-only decryption and scoring over a private channel."""

import base64

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .activation_crypto import VerificationUnavailable
from .activation_runtime import serve
from .biometric_custody import _KEY_REF, template_aad
from .face_matching import _MAX_TEMPLATES, _positive_id, MatchOutcome, TemplateCandidate, match_templates

RECOGNITION_REQUEST_LIMIT = 2 * 1024 * 1024


class _RecognitionCustody:
    def __init__(self, keys):
        self._keys = {}
        for (org, reference), key in keys.items():
            if (not _positive_id(org) or not isinstance(reference, str) or not _KEY_REF.fullmatch(reference)
                    or not isinstance(key, bytes) or len(key) != 32):
                raise ValueError("Invalid recognition key configuration")
            self._keys[org, reference] = AESGCM(key)

    def _open_candidate(self, expected_org, *, template_id, org, subject, consent, binding, revision, key_ref,
                        encryption_version, model_name, model_version, dimension, envelope):
        if (not _positive_id(org) or org != expected_org or not _positive_id(template_id) or not _positive_id(revision)
                or type(encryption_version) is not int or encryption_version != 1
                or model_name != "SFace" or model_version != "2021dec" or type(dimension) is not int or dimension != 128
                or not isinstance(envelope, str) or len(envelope) != 720):
            raise VerificationUnavailable("Invalid recognition candidate")
        aad = template_aad(org, subject, consent, binding, key_ref)
        sealed = base64.b64decode(envelope, validate=True)
        if len(sealed) != 540:
            raise VerificationUnavailable("Invalid recognition envelope")
        plaintext = self._keys[org, key_ref].decrypt(sealed[:12], sealed[12:], aad)
        return TemplateCandidate(org, subject, plaintext, template_id=template_id)

    def __call__(self, operation, *, org, query_embedding, templates):
        if (operation not in {"match", "match_for_authorization"} or not _positive_id(org) or not isinstance(templates, list)
                or len(templates) > _MAX_TEMPLATES or not isinstance(query_embedding, str)
                or len(query_embedding) != 684):
            raise VerificationUnavailable("Invalid recognition request")
        query = base64.b64decode(query_embedding, validate=True)
        candidates = []
        try:
            for template in templates:
                candidates.append(self._open_candidate(org, **template))
            result = match_templates(org, query, candidates)
        finally:
            candidates.clear()
            del query
        if result.outcome is MatchOutcome.INVALID_INPUT:
            raise VerificationUnavailable("Invalid recognition embedding")
        response = {"outcome": result.outcome.value, "subject_id": result.subject_id}
        if operation == "match_for_authorization":
            response["template_id"] = result.template_id
        return response


def recognition_custody_provider(connection, keys):
    """The isolated process accepts match jobs and returns outcomes only."""
    custody = _RecognitionCustody(keys)
    del keys
    serve(connection, custody, request_limit=RECOGNITION_REQUEST_LIMIT)
