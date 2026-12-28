"""RBAC authentication, signed bearer tokens, and deterministic TOTP-like MFA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

from fastapi import Depends, Header, HTTPException, status

from .db import MuhaiminXDatabase, verify_password


TOKEN_TTL_SECONDS = 8 * 3600
MFA_CHALLENGE_TTL_SECONDS = 300


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def compute_mfa_code(mfa_secret: str, *, step_seconds: int = 30, at_time: float | None = None) -> str:
    """Compute a deterministic 6-digit time-stepped HMAC MFA code."""
    ts = int(time.time() if at_time is None else at_time) // step_seconds
    digest = hmac.new(mfa_secret.encode("utf-8"), str(ts).encode("utf-8"), hashlib.sha256).digest()
    num = int.from_bytes(digest[:4], "big") % 1_000_000
    return f"{num:06d}"


def verify_mfa_code(mfa_secret: str, code: str) -> bool:
    """Verify 6-digit MFA code allowing +-1 time window for clock skew."""
    clean = code.strip()
    if len(clean) != 6 or not clean.isdigit():
        return False
    now = time.time()
    for offset in (0, -30, 30):
        expected = compute_mfa_code(mfa_secret, at_time=now + offset)
        if hmac.compare_digest(expected, clean):
            return True
    return False


class TokenService:
    """Lightweight HMAC-SHA256 JWT-style signed token issuer/verifier (zero external deps)."""

    def __init__(self, secret: str | None = None) -> None:
        self.secret = secret or os.environ.get("MUHAIMINX_JWT_SECRET", "muhaiminx-dev-token-secret-2026")

    def issue(self, claims: dict[str, Any], ttl_seconds: int = TOKEN_TTL_SECONDS) -> str:
        header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "MXJWT"}, separators=(",", ":")).encode("utf-8"))
        payload_data = {**claims, "iat": int(time.time()), "exp": int(time.time()) + ttl_seconds}
        payload = _b64url_encode(json.dumps(payload_data, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{header}.{payload}".encode("ascii")
        sig = hmac.new(self.secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        return f"{header}.{payload}.{_b64url_encode(sig)}"

    def verify(self, token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed authentication token")
        header, payload, sig_b64 = parts
        signing_input = f"{header}.{payload}".encode("ascii")
        expected_sig = hmac.new(self.secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        try:
            provided_sig = _b64url_decode(sig_b64)
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token encoding") from exc
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature")
        try:
            claims = json.loads(_b64url_decode(payload).decode("utf-8"))
        except Exception as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Corrupt token payload") from exc
        if claims.get("exp", 0) < int(time.time()):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
        return claims


def authenticate_user(db: MuhaiminXDatabase, email: str, password: str) -> dict[str, Any] | None:
    user = db.get_user_by_email(email)
    if not user:
        return None
    if not verify_password(password, user["password_hash"]):
        return None
    return user


def build_auth_dependency(token_service: TokenService):
    def get_current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing Bearer token")
        token = authorization.split(" ", 1)[1].strip()
        claims = token_service.verify(token)
        if claims.get("typ") != "session":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA verification required")
        return claims

    def require_roles(*allowed_roles: str):
        def checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
            if user.get("role") not in allowed_roles:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Role '{user.get('role')}' lacks permission; required: {', '.join(allowed_roles)}",
                )
            return user

        return checker

    return get_current_user, require_roles
