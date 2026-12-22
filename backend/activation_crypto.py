"""Step 43 verifier primitives. The caller supplies isolated admission and key custody."""

import base64
import hashlib
import hmac
import re
import secrets
import unicodedata
from typing import Protocol
from uuid import UUID

import pyotp
from argon2.exceptions import VerifyMismatchError
from argon2.low_level import Type, hash_secret, verify_secret
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_PHC = re.compile(
    rb"\$argon2id\$v=19\$m=([1-9][0-9]{0,6}),t=([1-9][0-9]{0,2}),p=([1-9][0-9]{0,2})"
    rb"\$[A-Za-z0-9+/]{21}[AQgw]\$[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]"
)
_TOKEN = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)
_OTP = re.compile(r"[0-9]{6}", re.ASCII)


class VerificationUnavailable(Exception):
    """A protected verifier dependency or its configuration failed."""


class MFAKeyCustody(Protocol):
    def wrap(self, data_key: bytes, context: bytes) -> tuple[str, bytes]: ...

    def unwrap(self, key_ref: str, wrapped: bytes, context: bytes) -> bytes: ...


def _identifier(value: int) -> bytes:
    if type(value) is not int or not 0 < value < 2**63:
        raise ValueError("Invalid activation identity")
    return value.to_bytes(8, "big")


def _uuid(value: UUID) -> bytes:
    if not isinstance(value, UUID) or not value.int:
        raise ValueError("Invalid activation correlation")
    return value.bytes


def new_token() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")


def token_digest(label: bytes, org: int, flow: UUID, token: str) -> bytes:
    if label not in (b"FA_ACT_CHALLENGE_V1", b"FA_ACT_HANDLE_V1", b"FA_ENROLL_HANDOFF_V1", b"FA_ADMIN_REFRESH_V1"):
        raise ValueError("Invalid activation token purpose")
    if not isinstance(token, str) or not _TOKEN.fullmatch(token):
        raise ValueError("Invalid activation token")
    raw = base64.urlsafe_b64decode(token + "=")
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != token:
        raise ValueError("Invalid activation token")
    return hashlib.sha256(label + _identifier(org) + _uuid(flow) + raw).digest()


def password_bytes(password: str, profile: str) -> bytes:
    if not isinstance(password, str) or len(password) > 128:
        raise ValueError("Invalid password input")
    if profile == "UTF8_NFC_V1":
        password = unicodedata.normalize("NFC", password)
    elif profile != "UTF8_EXACT_V1":
        raise VerificationUnavailable("Unknown password input profile")
    try:
        encoded = password.encode("utf-8", "strict")
    except UnicodeError:
        raise ValueError("Invalid password input") from None
    if not encoded or len(encoded) > 512:
        raise ValueError("Invalid password input")
    return encoded


def create_password_hash(password: str) -> str:
    """Hash a policy-admitted new enrollment password using its frozen input profile."""
    if len(password) < 15:
        raise ValueError("Invalid new password length")
    return _hash(password_bytes(password, "UTF8_NFC_V1"))


def _hash(password: bytes) -> str:
    return hash_secret(password, secrets.token_bytes(16), 3, 65536, 1, 32, Type.ID).decode("ascii")


def dummy_password_hash() -> str:
    return _hash(secrets.token_bytes(32))


def verify_password(verifier: str, password: str, profile: str) -> bool:
    if not isinstance(verifier, str) or len(verifier) > 160:
        raise VerificationUnavailable("Invalid stored password verifier")
    try:
        phc = verifier.encode("ascii")
    except UnicodeError:
        raise VerificationUnavailable("Invalid stored password verifier") from None
    params = _PHC.fullmatch(phc)
    if params is None:
        raise VerificationUnavailable("Invalid stored password verifier")
    memory, passes, lanes = map(int, params.groups())
    if not (19456 <= memory <= 262144 and 2 <= passes <= 10 and 1 <= lanes <= 8):
        raise VerificationUnavailable("Invalid stored password verifier cost")
    encoded = password_bytes(password, profile)
    try:
        return verify_secret(phc, encoded, Type.ID)
    except VerifyMismatchError:
        return False
    except Exception:
        raise VerificationUnavailable("Password verification failed") from None


def _factor_context(org: int, user: int, factor: UUID) -> bytes:
    return b"FA_TOTP_V1" + _identifier(org) + _identifier(user) + _uuid(factor) + b"TOTP"


def _key_ref_ok(key_ref: str) -> bool:
    try:
        return isinstance(key_ref, str) and bool(key_ref.strip()) and len(key_ref.encode("utf-8")) <= 256
    except UnicodeError:
        return False


def seal_factor(custody: MFAKeyCustody, org: int, user: int, factor: UUID) -> tuple[bytes, bytes, str]:
    context = _factor_context(org, user, factor)
    seed = secrets.token_bytes(20)
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    key_ref, wrapped = custody.wrap(key, context)
    if not _key_ref_ok(key_ref) or not isinstance(wrapped, bytes) or not 1 <= len(wrapped) <= 4096:
        raise VerificationUnavailable("Invalid wrapped MFA key")
    ciphertext = AESGCM(key).encrypt(nonce, seed, context)
    return seed, b"\x01\x01" + len(wrapped).to_bytes(4, "big") + nonce + ciphertext + wrapped, key_ref


def open_factor(
    custody: MFAKeyCustody, org: int, user: int, factor: UUID, envelope: bytes, key_ref: str
) -> bytes:
    if (
        not isinstance(envelope, bytes)
        or not 55 <= len(envelope) <= 4150
        or envelope[:2] != b"\x01\x01"
        or int.from_bytes(envelope[2:6], "big") != len(envelope) - 54
        or not _key_ref_ok(key_ref)
    ):
        raise VerificationUnavailable("Invalid MFA envelope")
    context = _factor_context(org, user, factor)
    try:
        key = custody.unwrap(key_ref, envelope[54:], context)
        if not isinstance(key, bytes) or len(key) != 32:
            raise VerificationUnavailable("Invalid MFA data key")
        return AESGCM(key).decrypt(envelope[6:18], envelope[18:54], context)
    except Exception:
        raise VerificationUnavailable("MFA envelope verification failed") from None


def totp_counter(seed: bytes, code: str, epoch_seconds: float) -> int | None:
    if not isinstance(code, str) or not _OTP.fullmatch(code):
        return None
    if len(seed) != 20 or not 30 <= epoch_seconds < 2**48:
        raise VerificationUnavailable("Invalid TOTP verifier context")
    counter = int(epoch_seconds) // 30
    otp = pyotp.TOTP(base64.b32encode(seed).decode("ascii"), digits=6, interval=30)
    matches = [
        candidate
        for candidate in (counter, counter - 1)
        if hmac.compare_digest(otp.generate_otp(candidate), code)
    ]
    return matches[0] if len(matches) == 1 else None
