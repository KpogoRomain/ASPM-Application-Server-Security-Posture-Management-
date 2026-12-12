"""RFC 6238 TOTP (SHA-1, 6 digits, 30 s) with encrypted-at-rest secrets and replay protection.

The secret is returned exactly once, by enroll_start(). It is stored Fernet-encrypted with a
key from the server environment, and no function here can hand it back to a caller outside
the verification path.
"""
from __future__ import annotations

import hmac
import io
import re
from typing import Optional
from urllib.parse import quote

import pyotp
import segno
from cryptography.fernet import Fernet, InvalidToken, MultiFernet

from . import clock
from .settings import get_settings

INTERVAL, DIGITS, WINDOW = 30, 6, 1          # accept the previous, current and next step
_CODE_RE = re.compile(r"^\d{6}$")


class SecretDecryptError(RuntimeError):
    pass


def _fernet() -> MultiFernet:
    return MultiFernet([Fernet(k.encode()) for k in get_settings().totp_keys])


def new_secret_b32() -> str:
    return pyotp.random_base32(32)             # 160 bits


def encrypt_secret(secret_b32: str) -> str:
    return _fernet().encrypt(secret_b32.encode()).decode()


def decrypt_secret(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise SecretDecryptError("cannot decrypt the stored TOTP secret (wrong or rotated-out key)") from exc


def otpauth_uri(secret_b32: str, username: str) -> str:
    issuer = get_settings().totp_issuer
    label = quote(f"{issuer}:{username}", safe="")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer, safe='')}"
            f"&algorithm=SHA1&digits={DIGITS}&period={INTERVAL}")


def qr_svg(uri: str) -> str:
    buf = io.BytesIO()
    segno.make(uri, error="m").save(buf, kind="svg", xmldecl=False, nl=False, scale=4, border=2)
    return buf.getvalue().decode("utf-8")


def current_step() -> int:
    return int(clock.now().timestamp()) // INTERVAL


def normalize_code(code: str) -> Optional[str]:
    cleaned = re.sub(r"[\s-]", "", code or "")
    return cleaned if _CODE_RE.match(cleaned) else None


def match_step(secret_b32: str, code: str, last_used_step: Optional[int]) -> Optional[int]:
    """Return the time step the code belongs to, or None. A step <= last_used_step is a replay."""
    cleaned = normalize_code(code)
    if cleaned is None:
        return None
    totp = pyotp.TOTP(secret_b32, digits=DIGITS, interval=INTERVAL)
    now_step = current_step()
    found: Optional[int] = None
    for step in range(now_step + WINDOW, now_step - WINDOW - 1, -1):       # newest first
        if hmac.compare_digest(totp.generate_otp(step), cleaned):
            found = step
            break
    if found is None or (last_used_step is not None and found <= last_used_step):
        return None
    return found
