import hashlib
import os
import secrets

from aas_ref.crypto.hashing import hmac_sha256


def _compute_chain(seed: str, chain_length: int, hmac_interval: int, hmac_key: str) -> str:
    """
    Core hash chain computation shared by provider verifier and agent solver.

    Algorithm:
      h = SHA-256(seed_bytes)           # step 0
      for i in range(1, chain_length):
          h = SHA-256(h)
          if (i + 1) % hmac_interval == 0:
              h = HMAC-SHA256(hmac_key_bytes, h)
      return h.hex()
    """
    seed_bytes = bytes.fromhex(seed)
    key_bytes = bytes.fromhex(hmac_key)

    h: bytes = hashlib.sha256(seed_bytes).digest()
    for i in range(1, chain_length):
        h = hashlib.sha256(h).digest()
        if (i + 1) % hmac_interval == 0:
            h = hmac_sha256(key_bytes, h)

    return h.hex()


class ComputeChainGenerator:
    def generate(self, difficulty: dict | None = None, seed: str | None = None) -> dict:
        """
        Generate compute_chain params:
        {
            "seed": <hex string>,
            "chain_length": int,
            "hmac_interval": int,
            "hmac_key": <hex string>
        }
        """
        diff = difficulty or {}
        chain_length = diff.get("chain_length", 5000)
        hmac_interval = diff.get("hmac_interval", 100)

        # Clamp to spec bounds
        chain_length = max(1000, min(50000, chain_length))
        hmac_interval = max(50, min(500, hmac_interval))

        return {
            "seed": secrets.token_hex(32),
            "chain_length": chain_length,
            "hmac_interval": hmac_interval,
            "hmac_key": secrets.token_hex(32),
        }


class ComputeChainVerifier:
    def verify(self, params: dict, response: dict) -> bool:
        """Verify response["result"] matches expected chain result."""
        expected = self.solve(params)
        return response.get("result") == expected["result"]

    def solve(self, params: dict) -> dict:
        """Compute the correct answer. Returns {"result": <hex>}."""
        result = _compute_chain(
            seed=params["seed"],
            chain_length=params["chain_length"],
            hmac_interval=params["hmac_interval"],
            hmac_key=params["hmac_key"],
        )
        return {"result": result}
