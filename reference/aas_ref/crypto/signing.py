import time

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def sign_nonce_proof(
    private_key: Ed25519PrivateKey,
    nonce: str,
    agent_id: str,
    manifest_etag: str | None = None,
    extra_claims: dict | None = None,
) -> str:
    """
    Create JWS compact serialization (actually a JWT with specific claims).

    Header: {"alg": "EdDSA", "typ": "axa+jwt"}
    Payload: {"nonce": nonce, "sub": agent_id, "iat": now, "manifest_etag": etag}
    Returns compact JWS string.
    """
    now = int(time.time())
    payload: dict = {
        "nonce": nonce,
        "sub": agent_id,
        "iat": now,
    }
    if manifest_etag is not None:
        payload["manifest_etag"] = manifest_etag
    if extra_claims:
        payload.update(extra_claims)

    return jwt.encode(
        payload,
        private_key,
        algorithm="EdDSA",
        headers={"typ": "axa+jwt", "alg": "EdDSA"},
    )


def verify_nonce_proof(token: str, public_key: Ed25519PublicKey, expected_nonce: str) -> dict:
    """
    Verify JWS nonce proof. Returns decoded claims.
    Raises ValueError on invalid signature or nonce mismatch.
    """
    try:
        claims = jwt.decode(
            token,
            public_key,
            algorithms=["EdDSA"],
            options={
                "verify_aud": False,
                "verify_exp": False,
            },
        )
    except jwt.PyJWTError as exc:
        raise ValueError(f"Invalid nonce proof signature: {exc}") from exc

    if claims.get("nonce") != expected_nonce:
        raise ValueError(
            f"Nonce mismatch: expected {expected_nonce!r}, got {claims.get('nonce')!r}"
        )

    return claims
