"""Isolated, encrypt-only custody for synthetic SFace-compatible fixtures."""

import base64
import math
import re
import secrets
import struct
from uuid import UUID

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .activation_crypto import VerificationUnavailable
from .activation_runtime import serve

_DIMENSION = 128
_KEY_REF = re.compile(r"[A-Za-z0-9._-]{1,64}")
_FIXTURES = {"basis-0": 0, "basis-1": 1}


def template_aad(org, user, consent, binding, key_ref):
    ids = (org, user, consent)
    if (any(type(number) is not int or not 0 < number < 2**63 for number in ids)
            or str(UUID(binding)) != binding or not UUID(binding).int or _KEY_REF.fullmatch(key_ref) is None):
        raise ValueError("Invalid template binding")
    return f"FA_TEMPLATE_V1|{org}|{user}|{consent}|{binding}|1|SFace|2021dec|128|{key_ref}".encode("ascii")


def synthetic_vector(name):
    index = _FIXTURES[name]
    vector = tuple(1.0 if position == index else 0.0 for position in range(_DIMENSION))
    if len(vector) != _DIMENSION or not all(map(math.isfinite, vector)) or not math.isclose(math.hypot(*vector), 1.0):
        raise VerificationUnavailable("Invalid synthetic profile")
    return struct.pack("<128f", *vector)


def biometric_key_provider(connection, key, key_ref):
    """A fresh, dedicated 256-bit key is supplied per isolated provider lifetime."""
    if len(key) != 32 or _KEY_REF.fullmatch(key_ref) is None:
        raise ValueError("Invalid biometric key configuration")
    cipher = AESGCM(key)
    remaining = 10000

    def dispatch(operation, *, org, user, consent, binding, fixture):
        nonlocal remaining
        if operation != "seal" or not remaining:
            raise VerificationUnavailable("Biometric key operation denied")
        aad = template_aad(org, user, consent, binding, key_ref)
        plaintext = synthetic_vector(fixture)
        nonce = secrets.token_bytes(12)
        remaining -= 1
        sealed = nonce + cipher.encrypt(nonce, plaintext, aad)
        return {"key_ref": key_ref, "envelope": base64.b64encode(sealed).decode("ascii")}

    serve(connection, dispatch)
