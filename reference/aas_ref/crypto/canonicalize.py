import hashlib

import rfc8785


def canonicalize(obj: dict | list) -> bytes:
    """Return RFC 8785 canonical JSON bytes."""
    return rfc8785.dumps(obj)


def canonical_hash(obj: dict | list) -> str:
    """Return hex SHA-256 of JCS canonical form."""
    return hashlib.sha256(canonicalize(obj)).hexdigest()
