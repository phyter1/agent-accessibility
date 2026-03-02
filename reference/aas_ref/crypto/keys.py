import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def generate_ed25519_keypair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate Ed25519 keypair."""
    private_key = Ed25519PrivateKey.generate()
    return private_key, private_key.public_key()


def private_key_to_bytes(key: Ed25519PrivateKey) -> bytes:
    """Return raw 32-byte private key."""
    return key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())


def public_key_to_bytes(key: Ed25519PublicKey) -> bytes:
    """Return raw 32-byte public key."""
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw)


def public_key_to_jwk(key: Ed25519PublicKey, kid: str = "default") -> dict:
    """Return JWK dict for Ed25519 public key."""
    raw_bytes = public_key_to_bytes(key)
    x = base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode()
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": "sig",
        "x": x,
    }


def jwks_document(keys: list[Ed25519PublicKey], kid_prefix: str = "key") -> dict:
    """Return JWKS document."""
    jwk_list = [
        public_key_to_jwk(key, kid=f"{kid_prefix}-{i}")
        for i, key in enumerate(keys)
    ]
    return {"keys": jwk_list}


def private_key_from_bytes(data: bytes) -> Ed25519PrivateKey:
    """Load Ed25519 private key from raw bytes."""
    return Ed25519PrivateKey.from_private_bytes(data)


def public_key_from_bytes(data: bytes) -> Ed25519PublicKey:
    """Load Ed25519 public key from raw bytes."""
    return Ed25519PublicKey.from_public_bytes(data)
