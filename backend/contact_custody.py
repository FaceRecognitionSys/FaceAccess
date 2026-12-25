"""Contact-only key provider for the isolated user-management worker."""

import base64
import re
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .activation_crypto import VerificationUnavailable
from .activation_runtime import serve

_KEY_REFERENCE = re.compile(rb"[A-Za-z0-9._-]{1,64}")


def contact_key_provider(connection, key, key_ref, *, open_only=False):
    """Serve one inherited contact channel with a dedicated AES-256 key."""
    reference = key_ref.encode("ascii")
    if len(key) != 32 or _KEY_REFERENCE.fullmatch(reference) is None:
        raise ValueError("Invalid contact key configuration")
    cipher = AESGCM(key)
    header = bytes((1, len(reference))) + reference

    def dispatch(operation, *, org, user, channel, value):
        if (any(type(identifier) is not int or not 0 < identifier < 2**63 for identifier in (org, user))
                or channel not in ("EMAIL", "WHATSAPP")):
            raise VerificationUnavailable("Invalid contact binding")
        aad = f"FA_CONTACT_V1|{org}|{user}|{channel}|".encode("ascii") + reference
        if operation == "seal" and not open_only:
            plaintext = value.encode("ascii")
            if not 0 < len(plaintext) <= 254:
                raise VerificationUnavailable("Invalid contact length")
            nonce = secrets.token_bytes(12)
            envelope = header + nonce + cipher.encrypt(nonce, plaintext, aad)
            return base64.b64encode(envelope).decode("ascii")
        if operation == ("open" if open_only else "authenticate"):
            envelope = base64.b64decode(value, validate=True)
            start = len(header)
            if not envelope.startswith(header) or not start + 28 < len(envelope) <= 1024:
                raise VerificationUnavailable("Invalid contact envelope")
            plaintext = cipher.decrypt(envelope[start:start + 12], envelope[start + 12:], aad)
            return plaintext.decode("ascii") if open_only else True
        raise VerificationUnavailable("Contact key operation denied")

    serve(connection, dispatch)
