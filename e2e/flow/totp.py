"""RFC 6238 TOTP (SHA-1, 6 digits, 30 s), standard library only, so the end-to-end suite needs no extra package."""
import base64
import hashlib
import hmac
import struct
import time


def totp(secret_b32: str, at: float | None = None, step: int = 30, digits: int = 6) -> str:
    key = base64.b32decode(secret_b32.replace(" ", "").upper() + "=" * (-len(secret_b32.replace(" ", "")) % 8))
    counter = int((time.time() if at is None else at) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


def next_window_wait(step: int = 30, margin: float = 1.5) -> float:
    """Seconds to wait so that a fresh code is used (a code is accepted once per window: do not reuse one just spent)."""
    return step - (time.time() % step) + margin
