"""
backend/auth/totp.py

Pure-stdlib RFC 6238 TOTP (HMAC-SHA1, 30s period, 6 digits) authenticator helpers.
Zero external runtime dependencies so multi-factor authentication works out of the box.
"""

import base64
import hashlib
import hmac
import secrets
import struct
import time
import urllib.parse
from typing import Optional


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generates a cryptographically random Base32-encoded TOTP shared secret."""
    raw = secrets.token_bytes(max(16, int(num_bytes)))
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _normalize_b32(secret: str) -> bytes:
    clean = secret.strip().replace(" ", "").upper()
    pad_len = (-len(clean)) % 8
    return base64.b32decode(clean + ("=" * pad_len), casefold=True)


def generate_totp_code(secret: str, *, for_time: Optional[float] = None, step_seconds: int = 30, digits: int = 6) -> str:
    """Computes the RFC 6238 6-digit TOTP code for a secret and Unix timestamp."""
    key = _normalize_b32(secret)
    ts = time.time() if for_time is None else float(for_time)
    counter = int(ts // max(1, step_seconds))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp_code_with_step(
    secret: str,
    code: Optional[str],
    *,
    window: int = 1,
    step_seconds: int = 30,
    digits: int = 6,
    for_time: Optional[float] = None,
) -> tuple[bool, int]:
    """Constant-time verification returning (matched, matched_time_step) for RFC 6238 replay prevention."""
    if not secret or not code:
        return False, -1
    candidate = "".join(ch for ch in str(code).strip() if ch.isdigit())
    if len(candidate) != digits:
        return False, -1
    now = time.time() if for_time is None else float(for_time)
    base_step = int(now // max(1, step_seconds))
    for offset_step in range(-window, window + 1):
        step_val = base_step + offset_step
        expected = generate_totp_code(
            secret,
            for_time=now + (offset_step * step_seconds),
            step_seconds=step_seconds,
            digits=digits,
        )
        if hmac.compare_digest(candidate, expected):
            return True, step_val
    return False, -1


def verify_totp_code(
    secret: str,
    code: Optional[str],
    *,
    window: int = 1,
    step_seconds: int = 30,
    digits: int = 6,
    for_time: Optional[float] = None,
) -> bool:
    """Constant-time verification allowing +-window clock skew steps."""
    matched, _ = verify_totp_code_with_step(
        secret,
        code,
        window=window,
        step_seconds=step_seconds,
        digits=digits,
        for_time=for_time,
    )
    return matched


def build_otpauth_uri(secret: str, account_email: str, issuer: str = "NetrIQ") -> str:
    """Builds a standard otpauth:// URI compatible with Google/Microsoft Authenticator & 1Password."""
    label = urllib.parse.quote(f"{issuer}:{account_email}")
    params = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"
