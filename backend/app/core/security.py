"""Privacy-preserving hashing, scrypt password hashing, and signed bearer tokens."""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import secrets
import time
from typing import Any


def hash_url_canonical(normalized_url: str) -> str:
    """Return a deterministic SHA-256 hex digest of a canonical normalized URL."""
    return hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()


def hmac_hash(value: str, secret: str) -> str:
    """Compute a keyed HMAC-SHA256 hex digest so values are not reversible."""
    return hmac.new(
        secret.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def daily_ip_bucket_hash(client_ip: str, secret: str) -> str:
    """Hash a client IP with the current UTC date so logs cannot track users across days."""
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return hmac_hash(f"{day}:{client_ip}", secret)


def hash_password(password: str) -> str:
    """Hash an admin password with stdlib scrypt and a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return f"scrypt${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored scrypt hash using constant-time comparison."""
    try:
        scheme, salt_hex, expected_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
        return hmac.compare_digest(derived.hex(), expected_hex)
    except Exception:
        return False


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_access_token(payload: dict[str, Any], secret: str, expires_in_seconds: int = 3600) -> str:
    """Create a compact HMAC-SHA256 signed bearer token with expiry."""
    body = {**payload, "exp": int(time.time()) + expires_in_seconds}
    body_b64 = _b64url_encode(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{body_b64}.{_b64url_encode(sig)}"


def verify_access_token(token: str, secret: str) -> dict[str, Any] | None:
    """Verify token signature and expiration. Returns payload dict or None."""
    try:
        body_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(secret.encode("utf-8"), body_b64.encode("ascii"), hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(body_b64).decode("utf-8"))
        if not isinstance(payload, dict) or int(payload.get("exp", 0)) <= int(time.time()):
            return None
        return payload
    except Exception:
        return None
