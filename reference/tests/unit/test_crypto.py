"""
Comprehensive tests for aas_ref.crypto: keys, signing, tokens, hashing.
"""
import hashlib
import hmac
import time

import pytest

from aas_ref.crypto import (
    canonical_hash,
    canonicalize,
    compute_event_hash,
    compute_hash_chain,
    decode_delegation_token,
    generate_ed25519_keypair,
    hmac_sha256,
    issue_delegation_token,
    issue_session_token,
    jwks_document,
    private_key_from_bytes,
    private_key_to_bytes,
    public_key_from_bytes,
    public_key_to_bytes,
    public_key_to_jwk,
    sha256_hex,
    sign_nonce_proof,
    verify_nonce_proof,
    verify_session_token,
)


# ---------------------------------------------------------------------------
# Ed25519 Key Generation and Roundtrip
# ---------------------------------------------------------------------------

class TestKeyGeneration:
    def test_generate_keypair_returns_distinct_keys(self) -> None:
        priv, pub = generate_ed25519_keypair()
        assert priv is not None
        assert pub is not None

    def test_private_key_to_bytes_is_32_bytes(self) -> None:
        priv, _ = generate_ed25519_keypair()
        raw = private_key_to_bytes(priv)
        assert isinstance(raw, bytes)
        assert len(raw) == 32

    def test_public_key_to_bytes_is_32_bytes(self) -> None:
        _, pub = generate_ed25519_keypair()
        raw = public_key_to_bytes(pub)
        assert isinstance(raw, bytes)
        assert len(raw) == 32

    def test_private_key_roundtrip(self) -> None:
        priv, _ = generate_ed25519_keypair()
        raw = private_key_to_bytes(priv)
        restored = private_key_from_bytes(raw)
        # Verify the restored key produces the same public key bytes
        assert public_key_to_bytes(priv.public_key()) == public_key_to_bytes(restored.public_key())

    def test_public_key_roundtrip(self) -> None:
        _, pub = generate_ed25519_keypair()
        raw = public_key_to_bytes(pub)
        restored = public_key_from_bytes(raw)
        assert public_key_to_bytes(pub) == public_key_to_bytes(restored)

    def test_two_keypairs_are_distinct(self) -> None:
        _, pub1 = generate_ed25519_keypair()
        _, pub2 = generate_ed25519_keypair()
        assert public_key_to_bytes(pub1) != public_key_to_bytes(pub2)


# ---------------------------------------------------------------------------
# JWK / JWKS Formatting
# ---------------------------------------------------------------------------

class TestJwkFormatting:
    def test_public_key_to_jwk_structure(self) -> None:
        _, pub = generate_ed25519_keypair()
        jwk = public_key_to_jwk(pub)
        assert jwk["kty"] == "OKP"
        assert jwk["crv"] == "Ed25519"
        assert jwk["use"] == "sig"
        assert jwk["kid"] == "default"
        assert "x" in jwk
        # x must be base64url without padding
        assert "=" not in jwk["x"]

    def test_public_key_to_jwk_custom_kid(self) -> None:
        _, pub = generate_ed25519_keypair()
        jwk = public_key_to_jwk(pub, kid="signing-key-1")
        assert jwk["kid"] == "signing-key-1"

    def test_jwk_x_field_roundtrips_to_raw_bytes(self) -> None:
        import base64
        _, pub = generate_ed25519_keypair()
        raw = public_key_to_bytes(pub)
        jwk = public_key_to_jwk(pub)
        # Restore x (add padding back for decoding)
        x_padded = jwk["x"] + "=" * (-len(jwk["x"]) % 4)
        recovered = base64.urlsafe_b64decode(x_padded)
        assert recovered == raw

    def test_jwks_document_single_key(self) -> None:
        _, pub = generate_ed25519_keypair()
        doc = jwks_document([pub])
        assert "keys" in doc
        assert len(doc["keys"]) == 1
        assert doc["keys"][0]["kid"] == "key-0"

    def test_jwks_document_multiple_keys(self) -> None:
        keys = [generate_ed25519_keypair()[1] for _ in range(3)]
        doc = jwks_document(keys, kid_prefix="provider")
        assert len(doc["keys"]) == 3
        kids = [k["kid"] for k in doc["keys"]]
        assert kids == ["provider-0", "provider-1", "provider-2"]

    def test_jwks_empty_key_list(self) -> None:
        doc = jwks_document([])
        assert doc == {"keys": []}


# ---------------------------------------------------------------------------
# Nonce Proof Sign / Verify Roundtrip
# ---------------------------------------------------------------------------

class TestNonceProof:
    def test_sign_verify_roundtrip(self) -> None:
        priv, pub = generate_ed25519_keypair()
        token = sign_nonce_proof(priv, nonce="nonce-abc", agent_id="agent://test/agent-1")
        claims = verify_nonce_proof(token, pub, expected_nonce="nonce-abc")
        assert claims["nonce"] == "nonce-abc"
        assert claims["sub"] == "agent://test/agent-1"

    def test_sign_includes_manifest_etag(self) -> None:
        priv, pub = generate_ed25519_keypair()
        token = sign_nonce_proof(
            priv,
            nonce="n1",
            agent_id="agent://test/a",
            manifest_etag="etag-xyz",
        )
        claims = verify_nonce_proof(token, pub, expected_nonce="n1")
        assert claims["manifest_etag"] == "etag-xyz"

    def test_sign_includes_extra_claims(self) -> None:
        priv, pub = generate_ed25519_keypair()
        token = sign_nonce_proof(
            priv,
            nonce="n2",
            agent_id="agent://test/b",
            extra_claims={"custom": "value"},
        )
        claims = verify_nonce_proof(token, pub, expected_nonce="n2")
        assert claims["custom"] == "value"

    def test_sign_sets_iat(self) -> None:
        priv, pub = generate_ed25519_keypair()
        before = int(time.time())
        token = sign_nonce_proof(priv, nonce="n3", agent_id="agent://test/c")
        after = int(time.time())
        claims = verify_nonce_proof(token, pub, expected_nonce="n3")
        assert before <= claims["iat"] <= after

    def test_verify_rejects_wrong_key(self) -> None:
        priv, _ = generate_ed25519_keypair()
        _, wrong_pub = generate_ed25519_keypair()
        token = sign_nonce_proof(priv, nonce="n4", agent_id="agent://test/d")
        with pytest.raises(ValueError, match="Invalid nonce proof"):
            verify_nonce_proof(token, wrong_pub, expected_nonce="n4")

    def test_verify_rejects_wrong_nonce(self) -> None:
        priv, pub = generate_ed25519_keypair()
        token = sign_nonce_proof(priv, nonce="correct-nonce", agent_id="agent://test/e")
        with pytest.raises(ValueError, match="Nonce mismatch"):
            verify_nonce_proof(token, pub, expected_nonce="wrong-nonce")

    def test_verify_rejects_tampered_token(self) -> None:
        priv, pub = generate_ed25519_keypair()
        token = sign_nonce_proof(priv, nonce="n5", agent_id="agent://test/f")
        # Tamper with the payload portion
        parts = token.split(".")
        tampered = parts[0] + "." + parts[1][:-4] + "AAAA" + "." + parts[2]
        with pytest.raises(ValueError):
            verify_nonce_proof(tampered, pub, expected_nonce="n5")


# ---------------------------------------------------------------------------
# Session Token Issue / Verify Roundtrip
# ---------------------------------------------------------------------------

class TestSessionToken:
    def _issue(
        self,
        priv=None,
        subject: str = "agent://test/agent",
        issuer: str = "https://provider.test",
        audience: str = "https://provider.test/api",
        assurance_level: str = "A1",
        scopes: list | None = None,
        risk_ceiling: str = "low",
        ttl_seconds: int = 900,
    ):
        if priv is None:
            priv, _ = generate_ed25519_keypair()
        if scopes is None:
            scopes = ["read", "write"]
        return priv, issue_session_token(
            priv,
            subject=subject,
            issuer=issuer,
            audience=audience,
            assurance_level=assurance_level,
            scopes=scopes,
            risk_ceiling=risk_ceiling,
            ttl_seconds=ttl_seconds,
        )

    def test_issue_verify_roundtrip(self) -> None:
        priv, token = self._issue()
        pub = priv.public_key()
        claims = verify_session_token(
            token, pub, issuer="https://provider.test", audience="https://provider.test/api"
        )
        assert claims["sub"] == "agent://test/agent"
        assert claims["iss"] == "https://provider.test"
        assert claims["aud"] == "https://provider.test/api"
        assert claims["aas:assurance_level"] == "A1"
        assert claims["aas:scopes"] == ["read", "write"]
        assert claims["aas:risk_ceiling"] == "low"

    def test_issue_includes_jti(self) -> None:
        priv, token = self._issue()
        claims = verify_session_token(
            token, priv.public_key(), issuer="https://provider.test", audience="https://provider.test/api"
        )
        assert "jti" in claims
        assert len(claims["jti"]) > 0

    def test_issue_two_tokens_have_distinct_jti(self) -> None:
        priv, _ = generate_ed25519_keypair()
        _, tok1 = self._issue(priv)
        _, tok2 = self._issue(priv)
        c1 = verify_session_token(tok1, priv.public_key(), issuer="https://provider.test", audience="https://provider.test/api")
        c2 = verify_session_token(tok2, priv.public_key(), issuer="https://provider.test", audience="https://provider.test/api")
        assert c1["jti"] != c2["jti"]

    def test_verify_rejects_wrong_key(self) -> None:
        priv, token = self._issue()
        _, wrong_pub = generate_ed25519_keypair()
        with pytest.raises(ValueError, match="Invalid session token"):
            verify_session_token(
                token, wrong_pub, issuer="https://provider.test", audience="https://provider.test/api"
            )

    def test_verify_rejects_wrong_issuer(self) -> None:
        priv, token = self._issue()
        with pytest.raises(ValueError, match="Invalid session token"):
            verify_session_token(
                token,
                priv.public_key(),
                issuer="https://wrong-issuer.test",
                audience="https://provider.test/api",
            )

    def test_verify_rejects_wrong_audience(self) -> None:
        priv, token = self._issue()
        with pytest.raises(ValueError, match="Invalid session token"):
            verify_session_token(
                token,
                priv.public_key(),
                issuer="https://provider.test",
                audience="https://wrong-audience.test",
            )

    def test_verify_rejects_expired_token(self) -> None:
        priv, token = self._issue(ttl_seconds=-1)  # already expired
        with pytest.raises(ValueError, match="Invalid session token"):
            verify_session_token(
                token,
                priv.public_key(),
                issuer="https://provider.test",
                audience="https://provider.test/api",
            )

    def test_issue_extra_claims(self) -> None:
        priv, _ = generate_ed25519_keypair()
        token = issue_session_token(
            priv,
            subject="agent://test/agent",
            issuer="https://provider.test",
            audience="https://provider.test/api",
            assurance_level="A2",
            scopes=["admin"],
            risk_ceiling="high",
            extra_claims={"custom_field": "custom_value"},
        )
        claims = verify_session_token(
            token, priv.public_key(), issuer="https://provider.test", audience="https://provider.test/api"
        )
        assert claims["custom_field"] == "custom_value"


# ---------------------------------------------------------------------------
# Delegation Token Issue / Decode Roundtrip
# ---------------------------------------------------------------------------

class TestDelegationToken:
    def _issue_delegation(self, priv=None):
        if priv is None:
            priv, _ = generate_ed25519_keypair()
        token = issue_delegation_token(
            priv,
            subject="agent://acme.corp/worker-1",
            delegator_sub="agent://acme.corp/orchestrator",
            root_sub="agent://acme.corp/orchestrator",
            delegation_depth=1,
            max_delegation_depth=3,
            delegation_fan_out=2,
            max_delegation_fan_out=5,
            delegated_scope=["read", "compute"],
            delegated_risk_ceiling="medium",
            delegated_assurance="A1",
            delegation_path=["agent://acme.corp/orchestrator", "agent://acme.corp/worker-1"],
            parent_assurance="A2",
            issuer="https://provider.test",
            audience="https://provider.test/api",
        )
        return priv, token

    def test_issue_decode_roundtrip(self) -> None:
        priv, token = self._issue_delegation()
        claims = decode_delegation_token(
            token, priv.public_key(), issuer="https://provider.test", audience="https://provider.test/api"
        )
        assert claims["sub"] == "agent://acme.corp/worker-1"
        assert claims["aas:delegator_sub"] == "agent://acme.corp/orchestrator"
        assert claims["aas:root_sub"] == "agent://acme.corp/orchestrator"
        assert claims["aas:delegation_depth"] == 1
        assert claims["aas:max_delegation_depth"] == 3
        assert claims["aas:delegation_fan_out"] == 2
        assert claims["aas:max_delegation_fan_out"] == 5
        assert claims["aas:delegated_scope"] == ["read", "compute"]
        assert claims["aas:delegated_risk_ceiling"] == "medium"
        assert claims["aas:delegated_assurance"] == "A1"
        assert claims["aas:delegation_path"] == [
            "agent://acme.corp/orchestrator",
            "agent://acme.corp/worker-1",
        ]
        assert claims["aas:parent_assurance"] == "A2"

    def test_delegation_token_optional_fields(self) -> None:
        priv, _ = generate_ed25519_keypair()
        token = issue_delegation_token(
            priv,
            subject="agent://test/sub",
            delegator_sub="agent://test/delegator",
            root_sub="agent://test/root",
            delegation_depth=0,
            max_delegation_depth=2,
            delegation_fan_out=1,
            max_delegation_fan_out=3,
            delegated_scope=["read"],
            delegated_risk_ceiling="low",
            delegated_assurance="A0",
            delegation_path=["agent://test/root", "agent://test/sub"],
            parent_assurance="A1",
            issuer="https://provider.test",
            audience="https://provider.test/api",
            callback_endpoint="https://agent.test/callback",
            manifest_etag="etag-abc",
        )
        claims = decode_delegation_token(
            token, priv.public_key(), issuer="https://provider.test", audience="https://provider.test/api"
        )
        assert claims["aas:callback_endpoint"] == "https://agent.test/callback"
        assert claims["aas:manifest_etag"] == "etag-abc"

    def test_decode_rejects_wrong_key(self) -> None:
        priv, token = self._issue_delegation()
        _, wrong_pub = generate_ed25519_keypair()
        with pytest.raises(ValueError, match="Invalid delegation token"):
            decode_delegation_token(
                token, wrong_pub, issuer="https://provider.test", audience="https://provider.test/api"
            )


# ---------------------------------------------------------------------------
# Hash Chain Computation (Known Vectors)
# ---------------------------------------------------------------------------

class TestHashChain:
    def test_single_iteration(self) -> None:
        # h[0] = SHA-256(seed)
        seed = "test-seed"
        expected = hashlib.sha256(seed.encode()).hexdigest()
        result = compute_hash_chain(seed, iterations=1)
        assert result == expected

    def test_two_iterations(self) -> None:
        seed = "test-seed"
        h0 = hashlib.sha256(seed.encode()).digest()
        h1 = hashlib.sha256(h0).hexdigest()
        result = compute_hash_chain(seed, iterations=2)
        assert result == h1

    def test_five_iterations(self) -> None:
        seed = "chain-seed"
        current = hashlib.sha256(seed.encode()).digest()
        for _ in range(4):
            current = hashlib.sha256(current).digest()
        expected = current.hex()
        result = compute_hash_chain(seed, iterations=5)
        assert result == expected

    def test_with_hmac_key(self) -> None:
        seed = "hmac-seed"
        key = b"secret-key-32-bytes-padded-here!"
        # Compute manually: hash chain of 3 iterations, then HMAC
        h = hashlib.sha256(seed.encode()).digest()
        for _ in range(2):
            h = hashlib.sha256(h).digest()
        expected = hmac.new(key, h, hashlib.sha256).hexdigest()
        result = compute_hash_chain(seed, iterations=3, hmac_key=key)
        assert result == expected

    def test_without_hmac_key(self) -> None:
        result = compute_hash_chain("seed", iterations=1, hmac_key=None)
        expected = hashlib.sha256("seed".encode()).hexdigest()
        assert result == expected

    def test_known_vector_iterations_10(self) -> None:
        """Known-good test vector: compute independently and compare."""
        seed = "aas-test-seed-v1"
        h = hashlib.sha256(seed.encode()).digest()
        for _ in range(9):
            h = hashlib.sha256(h).digest()
        expected = h.hex()
        assert compute_hash_chain(seed, iterations=10) == expected


# ---------------------------------------------------------------------------
# HMAC-SHA256
# ---------------------------------------------------------------------------

class TestHmacSha256:
    def test_output_is_bytes(self) -> None:
        result = hmac_sha256(b"key", b"data")
        assert isinstance(result, bytes)
        assert len(result) == 32  # SHA-256 output

    def test_known_vector(self) -> None:
        key = b"secret"
        data = b"message"
        expected = hmac.new(key, data, hashlib.sha256).digest()
        assert hmac_sha256(key, data) == expected

    def test_different_keys_produce_different_output(self) -> None:
        data = b"same-data"
        out1 = hmac_sha256(b"key1", data)
        out2 = hmac_sha256(b"key2", data)
        assert out1 != out2

    def test_different_data_produces_different_output(self) -> None:
        key = b"same-key"
        out1 = hmac_sha256(key, b"data1")
        out2 = hmac_sha256(key, b"data2")
        assert out1 != out2


# ---------------------------------------------------------------------------
# SHA-256 Hex
# ---------------------------------------------------------------------------

class TestSha256Hex:
    def test_empty_bytes(self) -> None:
        expected = hashlib.sha256(b"").hexdigest()
        assert sha256_hex(b"") == expected

    def test_known_input(self) -> None:
        data = b"hello world"
        expected = hashlib.sha256(data).hexdigest()
        assert sha256_hex(data) == expected

    def test_output_is_hex_string(self) -> None:
        result = sha256_hex(b"test")
        assert isinstance(result, str)
        assert len(result) == 64
        # Must be valid hex
        int(result, 16)


# ---------------------------------------------------------------------------
# Event Hash Computation (Audit Chain)
# ---------------------------------------------------------------------------

class TestComputeEventHash:
    def test_genesis_event(self) -> None:
        event = {"action": "start", "timestamp": 1000}
        result = compute_event_hash(event, "genesis")
        assert isinstance(result, str)
        assert len(result) == 64
        # Verify manually: SHA-256(JCS(event) + "genesis".encode())
        expected = hashlib.sha256(
            canonicalize(event) + b"genesis"
        ).hexdigest()
        assert result == expected

    def test_chained_events_are_linked(self) -> None:
        event1 = {"action": "start", "seq": 1}
        event2 = {"action": "process", "seq": 2}
        hash1 = compute_event_hash(event1, "genesis")
        hash2 = compute_event_hash(event2, hash1)
        # hash2 depends on hash1 — changing event1 changes hash2
        assert hash2 != compute_event_hash(event2, "genesis")

    def test_different_events_produce_different_hashes(self) -> None:
        h1 = compute_event_hash({"x": 1}, "genesis")
        h2 = compute_event_hash({"x": 2}, "genesis")
        assert h1 != h2

    def test_same_event_different_prev_hash_differ(self) -> None:
        event = {"action": "test"}
        h1 = compute_event_hash(event, "genesis")
        h2 = compute_event_hash(event, "a" * 64)
        assert h1 != h2

    def test_audit_chain_of_three_events(self) -> None:
        events = [
            {"action": "create", "id": "e1"},
            {"action": "update", "id": "e2"},
            {"action": "delete", "id": "e3"},
        ]
        prev = "genesis"
        hashes = []
        for event in events:
            h = compute_event_hash(event, prev)
            hashes.append(h)
            prev = h
        # All hashes are distinct
        assert len(set(hashes)) == 3
        # Each hash is 64-char hex
        for h in hashes:
            assert len(h) == 64
