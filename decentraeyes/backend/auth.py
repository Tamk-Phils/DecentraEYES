"""Authentication (JWT + Supabase Auth compatible) and RBAC enforcement."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from decentraeyes.common.schemas import UserRole

bearer_scheme = HTTPBearer(auto_error=False)

ROLE_RANK: dict[UserRole, int] = {
    UserRole.VIEWER: 1,
    UserRole.ANALYST: 2,
    UserRole.ADMIN: 3,
}


@dataclass(frozen=True, slots=True)
class AuthenticatedUser:
    user_id: str
    username: str
    role: UserRole


def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt_bytes = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 200_000)
    return (
        f"pbkdf2_sha256$200000$"
        f"{base64.b64encode(salt_bytes).decode('ascii')}$"
        f"{base64.b64encode(digest).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-SHA256 hash."""
    try:
        scheme, iter_str, salt_b64, digest_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt_bytes = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt_bytes, iterations
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_access_token(
    user_id: str,
    username: str,
    role: UserRole,
    secret: str,
    expires_in_seconds: int = 3600 * 12,
) -> str:
    """Create an HS256 JWT compatible with local and Supabase-style role claims."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": user_id,
        "username": username,
        "role": role.value,
        "app_metadata": {"role": role.value},
        "iat": now,
        "exp": now + expires_in_seconds,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def decode_access_token(token: str, secrets_to_try: list[str]) -> AuthenticatedUser:
    """Validate an HS256 JWT (local or Supabase JWT secret) and extract user claims."""
    try:
        h_b64, p_b64, s_b64 = token.split(".", 2)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Malformed bearer token"
        ) from exc

    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    try:
        sig = _b64url_decode(s_b64)
        header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
        payload: dict[str, Any] = json.loads(_b64url_decode(p_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token encoding"
        ) from exc

    if header.get("alg") != "HS256":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Unsupported JWT algorithm"
        )

    valid_sig = any(
        hmac.compare_digest(
            hmac.new(sec.encode("utf-8"), signing_input, hashlib.sha256).digest(), sig
        )
        for sec in secrets_to_try
        if sec
    )
    if not valid_sig:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token signature"
        )

    exp = payload.get("exp")
    if exp is not None and int(exp) < int(time.time()):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired"
        )

    raw_role = (
        payload.get("app_metadata", {}).get("role")
        or payload.get("user_metadata", {}).get("role")
        or payload.get("role")
        or UserRole.VIEWER.value
    )
    try:
        role = UserRole(raw_role)
    except ValueError:
        role = UserRole.VIEWER

    username = str(payload.get("username") or payload.get("email") or payload.get("sub") or "user")
    user_id = str(payload.get("sub") or username)
    return AuthenticatedUser(user_id=user_id, username=username, role=role)


def require_role(minimum_role: UserRole) -> Callable[..., AuthenticatedUser]:
    """FastAPI dependency factory enforcing RBAC hierarchy (viewer < analyst < admin)."""

    def _dependency(
        request: Request,
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> AuthenticatedUser:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
            )
        settings = request.app.state.settings
        secrets_list = [settings.jwt_secret, settings.supabase_jwt_secret]
        user = decode_access_token(credentials.credentials, secrets_list)
        if ROLE_RANK[user.role] < ROLE_RANK[minimum_role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires {minimum_role.value} role or higher",
            )
        return user

    return _dependency
