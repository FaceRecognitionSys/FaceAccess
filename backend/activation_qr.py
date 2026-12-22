"""Local no-network rendering of the one-time TOTP enrollment image."""

from io import BytesIO

import qrcode
from qrcode.image.pure import PyPNGImage


def render_qr(seed: str) -> bytes:
    uri = f"otpauth://totp/FaceAccess:Initial%20Administrator?secret={seed}&issuer=FaceAccess"
    output = BytesIO()
    qrcode.make(uri, image_factory=PyPNGImage).save(output)
    return output.getvalue()
