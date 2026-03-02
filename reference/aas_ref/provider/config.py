from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from aas_ref.crypto.keys import generate_ed25519_keypair


@dataclass
class ProviderConfig:
    service_name: str = "aas-reference-provider"
    base_url: str = "http://localhost:8000"
    environment: str = "local"
    conformance_level: str = "operational"

    # Crypto
    private_key: Ed25519PrivateKey = field(default_factory=lambda: generate_ed25519_keypair()[0])

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    # Auth
    issuer: str = "aas-reference-provider"
    audience: str = "http://localhost:8000"

    # Timing
    nonce_ttl_seconds: int = 60
    challenge_ttl_seconds: int = 60
    token_ttl_seconds: int = 900

    # AXA
    supported_assurance_levels: list[str] = field(
        default_factory=lambda: ["A0", "A1", "A2"]
    )
    minimum_assurance_level: str = "A0"

    # Delegation
    max_delegation_depth: int = 5
    max_delegation_fan_out: int = 20

    # Manifest
    manifest_etag: str = 'W/"v0.6-ref-001"'
    scopes_supported: list[str] = field(
        default_factory=lambda: ["tasks.read", "tasks.write", "accounts.delete"]
    )
