#!/usr/bin/env python3
"""Offline capability tokens for intermittently connected devices."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Optional, Sequence


_PREFIX = "cs1"
_ALGORITHM = "HS256"
_MAX_TOKEN_BYTES = 8192
_DEFAULT_TTL_SECONDS = 3600
_MAX_TTL_SECONDS = 31 * 24 * 60 * 60


def _result(success: bool, error: str = "", value: Any = None) -> dict[str, Any]:
    """Return the package's consistent result structure."""
    return {"success": success, "error": error, "result": value}


def _b64_encode(value: bytes) -> str:
    """Encode bytes as unpadded URL-safe Base64."""
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64_decode(value: str) -> bytes:
    """Decode unpadded URL-safe Base64 and reject malformed input."""
    if not isinstance(value, str) or not value or len(value) > _MAX_TOKEN_BYTES:
        raise ValueError("invalid base64 segment")
    padding = "=" * (-len(value) % 4)
    decoded = base64.urlsafe_b64decode((value + padding).encode("ascii"))
    if not decoded:
        raise ValueError("empty base64 segment")
    return decoded


def _canonical_json(value: dict[str, Any]) -> bytes:
    """Serialize a JSON object deterministically."""
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")


def _validate_secret(secret: bytes) -> Optional[str]:
    """Validate a signing secret and return an error when invalid."""
    if not isinstance(secret, bytes):
        return "secret must be bytes"
    if len(secret) < 16:
        return "secret must contain at least 16 bytes"
    return None


def _validate_text(value: str, field: str, maximum: int = 128) -> Optional[str]:
    """Validate a bounded non-empty text field."""
    if not isinstance(value, str) or not value.strip():
        return f"{field} must be a non-empty string"
    if len(value) > maximum:
        return f"{field} exceeds {maximum} characters"
    return None


def _validate_scopes(scopes: Sequence[str]) -> Optional[str]:
    """Validate capability scope names."""
    if not isinstance(scopes, (list, tuple)) or not scopes:
        return "scopes must contain at least one scope"
    for scope in scopes:
        error = _validate_text(scope, "scope", 96)
        if error:
            return error
    if len(set(scopes)) != len(scopes):
        return "scopes must not contain duplicates"
    return None


def _sign(signing_input: bytes, secret: bytes) -> bytes:
    """Create an HMAC-SHA256 signature."""
    return hmac.new(secret, signing_input, hashlib.sha256).digest()


def issue_token(
    secret: bytes,
    subject: str,
    scopes: Sequence[str],
    ttl_seconds: int = _DEFAULT_TTL_SECONDS,
    audience: Optional[str] = None,
    max_uses: Optional[int] = None,
    now: Optional[int] = None,
    token_id: Optional[str] = None,
) -> dict[str, Any]:
    """Issue a signed capability token.

    Args:
        secret: At least 16 bytes used for HMAC signing.
        subject: Device or service receiving the capability.
        scopes: Non-empty capability names.
        ttl_seconds: Lifetime from ``now`` in seconds.
        audience: Optional verifier audience.
        max_uses: Optional replay limit enforced by ``ReplayGuard``.
        now: Optional Unix timestamp for deterministic tests.
        token_id: Optional unique identifier for deterministic tests.

    Returns:
        A dict with ``success``, ``error``, and ``result`` keys. ``result`` is
        the token string on success.
    """
    secret_error = _validate_secret(secret)
    if secret_error:
        return _result(False, secret_error)
    subject_error = _validate_text(subject, "subject")
    if subject_error:
        return _result(False, subject_error)
    scope_error = _validate_scopes(scopes)
    if scope_error:
        return _result(False, scope_error)
    if not isinstance(ttl_seconds, int) or isinstance(ttl_seconds, bool):
        return _result(False, "ttl_seconds must be an integer")
    if ttl_seconds < 1 or ttl_seconds > _MAX_TTL_SECONDS:
        return _result(False, f"ttl_seconds must be between 1 and {_MAX_TTL_SECONDS}")
    if audience is not None:
        audience_error = _validate_text(audience, "audience")
        if audience_error:
            return _result(False, audience_error)
    if max_uses is not None and (not isinstance(max_uses, int) or isinstance(max_uses, bool) or max_uses < 1):
        return _result(False, "max_uses must be a positive integer")
    issued_at = int(time.time()) if now is None else now
    if not isinstance(issued_at, int) or isinstance(issued_at, bool) or issued_at < 0:
        return _result(False, "now must be a non-negative integer")
    identifier = secrets.token_urlsafe(16) if token_id is None else token_id
    identifier_error = _validate_text(identifier, "token_id", 128)
    if identifier_error:
        return _result(False, identifier_error)

    header = {"alg": _ALGORITHM, "typ": "CAPSEAL", "v": 1}
    claims: dict[str, Any] = {
        "sub": subject,
        "scp": list(scopes),
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": identifier,
    }
    if audience is not None:
        claims["aud"] = audience
    if max_uses is not None:
        claims["muse"] = max_uses
    encoded_header = _b64_encode(_canonical_json(header))
    encoded_claims = _b64_encode(_canonical_json(claims))
    signing_input = f"{_PREFIX}.{encoded_header}.{encoded_claims}".encode("ascii")
    signature = _b64_encode(_sign(signing_input, secret))
    return _result(True, value=f"{_PREFIX}.{encoded_header}.{encoded_claims}.{signature}")


def _decode_and_verify(token: str, secret: bytes) -> dict[str, Any]:
    """Verify token structure, signature, and claims without time checks."""
    secret_error = _validate_secret(secret)
    if secret_error:
        return _result(False, secret_error)
    if not isinstance(token, str) or len(token.encode("utf-8")) > _MAX_TOKEN_BYTES:
        return _result(False, "token must be a bounded string")
    parts = token.split(".")
    if len(parts) != 4 or parts[0] != _PREFIX:
        return _result(False, "invalid token format")
    try:
        header_bytes = _b64_decode(parts[1])
        claims_bytes = _b64_decode(parts[2])
        signature = _b64_decode(parts[3])
        header = json.loads(header_bytes)
        claims = json.loads(claims_bytes)
    except (ValueError, UnicodeError, json.JSONDecodeError, base64.binascii.Error) as exc:
        return _result(False, f"invalid token encoding: {exc}")
    if not isinstance(header, dict) or header != {"alg": _ALGORITHM, "typ": "CAPSEAL", "v": 1}:
        return _result(False, "unsupported token header")
    if not isinstance(claims, dict):
        return _result(False, "token claims must be an object")
    signing_input = f"{_PREFIX}.{parts[1]}.{parts[2]}".encode("ascii")
    expected = _sign(signing_input, secret)
    if not hmac.compare_digest(signature, expected):
        return _result(False, "invalid signature")
    required = {"sub", "scp", "iat", "exp", "jti"}
    if not required.issubset(claims):
        return _result(False, "token is missing required claims")
    if _validate_text(claims["sub"], "subject") or _validate_text(claims["jti"], "token_id"):
        return _result(False, "invalid subject or token id")
    if _validate_scopes(claims["scp"]):
        return _result(False, "invalid scopes")
    for field in ("iat", "exp"):
        if not isinstance(claims[field], int) or isinstance(claims[field], bool) or claims[field] < 0:
            return _result(False, f"invalid {field} claim")
    if claims["exp"] <= claims["iat"]:
        return _result(False, "token expiry must be after issue time")
    if "muse" in claims and (not isinstance(claims["muse"], int) or isinstance(claims["muse"], bool) or claims["muse"] < 1):
        return _result(False, "invalid max-uses claim")
    if "aud" in claims and _validate_text(claims["aud"], "audience"):
        return _result(False, "invalid audience claim")
    return _result(True, value=claims)


def verify_token(
    token: str,
    secret: bytes,
    required_scope: Optional[str] = None,
    audience: Optional[str] = None,
    now: Optional[int] = None,
    replay_guard: Optional["ReplayGuard"] = None,
) -> dict[str, Any]:
    """Verify a capability token and optionally consume a replay budget.

    Args:
        token: Token returned by ``issue_token``.
        secret: HMAC secret matching the issuer's secret.
        required_scope: Optional scope that must be present.
        audience: Optional expected audience.
        now: Optional Unix timestamp for deterministic tests.
        replay_guard: Optional process-local guard for ``max_uses`` claims.

    Returns:
        A consistent result dict whose result is the verified claims.
    """
    decoded = _decode_and_verify(token, secret)
    if not decoded["success"]:
        return decoded
    claims = decoded["result"]
    current = int(time.time()) if now is None else now
    if not isinstance(current, int) or isinstance(current, bool) or current < 0:
        return _result(False, "now must be a non-negative integer")
    if current < claims["iat"]:
        return _result(False, "token is not active yet")
    if current >= claims["exp"]:
        return _result(False, "token has expired")
    if required_scope is not None:
        scope_error = _validate_text(required_scope, "required_scope", 96)
        if scope_error:
            return _result(False, scope_error)
        if required_scope not in claims["scp"]:
            return _result(False, "required scope is not granted")
    if audience is not None:
        audience_error = _validate_text(audience, "audience")
        if audience_error:
            return _result(False, audience_error)
        if claims.get("aud") != audience:
            return _result(False, "audience mismatch")
    if replay_guard is not None and "muse" in claims:
        consumed = replay_guard.consume(claims["jti"], claims["muse"])
        if not consumed["success"]:
            return consumed
    return _result(True, value=claims)


class ReplayGuard:
    """Thread-safe in-memory replay budget for bounded-use tokens."""

    def __init__(self) -> None:
        """Create an empty replay guard."""
        self._uses: dict[str, int] = {}
        self._lock = threading.Lock()

    def consume(self, token_id: str, max_uses: int) -> dict[str, Any]:
        """Consume one use and reject calls beyond the token's budget."""
        identifier_error = _validate_text(token_id, "token_id")
        if identifier_error:
            return _result(False, identifier_error)
        if not isinstance(max_uses, int) or isinstance(max_uses, bool) or max_uses < 1:
            return _result(False, "max_uses must be a positive integer")
        with self._lock:
            used = self._uses.get(token_id, 0)
            if used >= max_uses:
                return _result(False, "token replay budget exhausted")
            self._uses[token_id] = used + 1
            return _result(True, value={"used": used + 1, "remaining": max_uses - used - 1})


def _load_secret(args: argparse.Namespace) -> dict[str, Any]:
    """Load a CLI secret from an explicit value or environment variable."""
    value = args.secret if args.secret is not None else os.environ.get(args.secret_env, "")
    if not value:
        return _result(False, f"provide --secret or set {args.secret_env}")
    return _result(True, value=value.encode("utf-8"))


def _print_cli(value: dict[str, Any], as_json: bool) -> int:
    """Print a CLI result and return a process exit code."""
    if as_json:
        print(json.dumps(value, sort_keys=True))
    elif value["success"]:
        result = value["result"]
        print(result if isinstance(result, str) else json.dumps(result, sort_keys=True, indent=2))
    else:
        print(f"error: {value['error']}", file=sys.stderr)
    return 0 if value["success"] else 2


def _build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser."""
    parser = argparse.ArgumentParser(description="Issue and verify offline capability tokens.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    issue = subparsers.add_parser("issue", help="issue a signed capability token")
    issue.add_argument("--subject", required=True)
    issue.add_argument("--scope", action="append", required=True)
    issue.add_argument("--ttl", type=int, default=_DEFAULT_TTL_SECONDS)
    issue.add_argument("--audience")
    issue.add_argument("--max-uses", type=int)
    issue.add_argument("--secret")
    issue.add_argument("--secret-env", default="CAPSEAL_SECRET")
    issue.add_argument("--json", action="store_true")
    verify = subparsers.add_parser("verify", help="verify a capability token")
    verify.add_argument("--token", required=True)
    verify.add_argument("--scope")
    verify.add_argument("--audience")
    verify.add_argument("--now", type=int)
    verify.add_argument("--secret")
    verify.add_argument("--secret-env", default="CAPSEAL_SECRET")
    verify.add_argument("--json", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the CLI with validated arguments."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    secret = _load_secret(args)
    if not secret["success"]:
        return _print_cli(secret, args.json)
    if args.command == "issue":
        result = issue_token(secret["result"], args.subject, args.scope, args.ttl, args.audience, args.max_uses)
    else:
        result = verify_token(args.token, secret["result"], args.scope, args.audience, args.now)
    return _print_cli(result, args.json)


if __name__ == "__main__":
    raise SystemExit(main())
