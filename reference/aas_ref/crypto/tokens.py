import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

_JWT_ALGORITHM = "EdDSA"
_JWT_TYPE = "axa+jwt"
_DECODE_OPTIONS = {"require": ["exp", "nbf", "iat", "sub", "iss", "aud", "jti"]}


def issue_session_token(
    private_key: Ed25519PrivateKey,
    subject: str,
    issuer: str,
    audience: str,
    assurance_level: str,
    scopes: list[str],
    risk_ceiling: str,
    ttl_seconds: int = 900,
    extra_claims: dict | None = None,
) -> str:
    """
    Issue AXA session JWT.

    typ header: axa+jwt
    Claims: sub, iss, aud, iat, exp, nbf, jti (uuid4),
            aas:assurance_level, aas:scopes, aas:risk_ceiling
    """
    now = int(time.time())
    payload: dict = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),
        "aas:assurance_level": assurance_level,
        "aas:scopes": scopes,
        "aas:risk_ceiling": risk_ceiling,
    }
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(
        payload,
        private_key,
        algorithm=_JWT_ALGORITHM,
        headers={"typ": _JWT_TYPE, "alg": _JWT_ALGORITHM},
    )


def verify_session_token(
    token: str,
    public_key: Ed25519PublicKey,
    issuer: str,
    audience: str,
) -> dict:
    """
    Verify and decode AXA session JWT.
    Validates: signature, exp, nbf, iss, aud.
    Returns full claims dict.
    """
    try:
        return jwt.decode(
            token,
            public_key,
            algorithms=[_JWT_ALGORITHM],
            audience=audience,
            issuer=issuer,
            options=_DECODE_OPTIONS,
        )
    except jwt.PyJWTError as exc:
        raise ValueError(f"Invalid session token: {exc}") from exc


def issue_delegation_token(
    private_key: Ed25519PrivateKey,
    subject: str,
    delegator_sub: str,
    root_sub: str,
    delegation_depth: int,
    max_delegation_depth: int,
    delegation_fan_out: int,
    max_delegation_fan_out: int,
    delegated_scope: list[str],
    delegated_risk_ceiling: str,
    delegated_assurance: str,
    delegation_path: list[str],
    parent_assurance: str,
    issuer: str,
    audience: str,
    ttl_seconds: int = 900,
    callback_endpoint: str | None = None,
    manifest_etag: str | None = None,
) -> str:
    """Issue delegation JWT with all AXA delegation claims."""
    now = int(time.time())
    payload: dict = {
        "sub": subject,
        "iss": issuer,
        "aud": audience,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_seconds,
        "jti": str(uuid.uuid4()),
        "aas:delegator_sub": delegator_sub,
        "aas:root_sub": root_sub,
        "aas:delegation_depth": delegation_depth,
        "aas:max_delegation_depth": max_delegation_depth,
        "aas:delegation_fan_out": delegation_fan_out,
        "aas:max_delegation_fan_out": max_delegation_fan_out,
        "aas:delegated_scope": delegated_scope,
        "aas:delegated_risk_ceiling": delegated_risk_ceiling,
        "aas:delegated_assurance": delegated_assurance,
        "aas:delegation_path": delegation_path,
        "aas:parent_assurance": parent_assurance,
    }
    if callback_endpoint is not None:
        payload["aas:callback_endpoint"] = callback_endpoint
    if manifest_etag is not None:
        payload["aas:manifest_etag"] = manifest_etag

    return jwt.encode(
        payload,
        private_key,
        algorithm=_JWT_ALGORITHM,
        headers={"typ": _JWT_TYPE, "alg": _JWT_ALGORITHM},
    )


def decode_delegation_token(
    token: str,
    public_key: Ed25519PublicKey,
    issuer: str,
    audience: str,
) -> dict:
    """Decode and verify delegation JWT."""
    try:
        return jwt.decode(
            token,
            public_key,
            algorithms=[_JWT_ALGORITHM],
            audience=audience,
            issuer=issuer,
        )
    except jwt.PyJWTError as exc:
        raise ValueError(f"Invalid delegation token: {exc}") from exc
