import hashlib
import hmac as _hmac

from .canonicalize import canonicalize


def sha256_hex(data: bytes) -> str:
    """SHA-256 hash returning hex string."""
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256."""
    return _hmac.new(key, data, hashlib.sha256).digest()


def compute_hash_chain(seed: str, iterations: int, hmac_key: bytes | None = None) -> str:
    """
    Compute a SHA-256 hash chain.

    h[0] = SHA-256(seed)
    h[i] = SHA-256(h[i-1]) for i > 0

    If hmac_key provided, final result = HMAC-SHA256(hmac_key, h[iterations-1]).
    Returns hex string.
    """
    current: bytes = hashlib.sha256(seed.encode()).digest()
    for _ in range(iterations - 1):
        current = hashlib.sha256(current).digest()

    if hmac_key is not None:
        return hmac_sha256(hmac_key, current).hex()
    return current.hex()


def compute_event_hash(event_data: dict, prev_hash: str) -> str:
    """
    Audit chain hash: SHA-256(JCS(event_data) + prev_hash_bytes)

    prev_hash is "genesis" for first event, hex string otherwise.
    """
    canonical_bytes = canonicalize(event_data)
    prev_hash_bytes = prev_hash.encode()
    return hashlib.sha256(canonical_bytes + prev_hash_bytes).hexdigest()
