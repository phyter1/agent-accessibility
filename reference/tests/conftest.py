"""
Shared fixtures for integration tests.
"""
import pytest
import httpx
from httpx import ASGITransport

from aas_ref.crypto.keys import generate_ed25519_keypair
from aas_ref.crypto.signing import sign_nonce_proof
from aas_ref.provider.app import create_app
from aas_ref.provider.audit.chain import AuditChain
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.session.behavioral import BehavioralScorer
from aas_ref.provider.session.micro_challenge import MicroChallengeManager
from aas_ref.provider.session.store import SessionStore


@pytest.fixture
def keypair():
    return generate_ed25519_keypair()


@pytest.fixture
def provider_config():
    return ProviderConfig()


@pytest.fixture
def app(provider_config):
    """Create FastAPI app with state pre-initialized (lifespan not triggered by ASGITransport)."""
    application = create_app(provider_config)
    # Pre-initialize state that the lifespan would normally set up
    application.state.config = provider_config
    application.state.store = SessionStore()
    application.state.audit = AuditChain()
    application.state.scorer = BehavioralScorer()
    application.state.micro = MicroChallengeManager()
    return application


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as c:
        yield c


@pytest.fixture
def agent_id():
    return "agent://test-agent/v1"


# ---------------------------------------------------------------------------
# Helper functions for common handshake steps
# ---------------------------------------------------------------------------

async def get_nonce(client, agent_id, assurance="A1", etag=None):
    resp = await client.post(
        "/v1/auth/nonce",
        json={
            "agent_id": agent_id,
            "requested_scopes": ["tasks.read", "tasks.write"],
            "requested_risk_ceiling": "medium",
            "requested_assurance": assurance,
            "manifest_etag": etag,
        },
    )
    return resp


async def complete_handshake(client, agent_id, private_key, assurance="A1", etag=None):
    """Complete full handshake and return token response dict."""
    from aas_ref.agent.solvers.compute_chain import solve as solve_compute
    from aas_ref.agent.solvers.schema_transform import solve as solve_transform
    from aas_ref.agent.solvers.state_traversal import solve as solve_traversal

    SOLVERS = {
        "compute_chain": solve_compute,
        "schema_transform": solve_transform,
        "state_traversal": solve_traversal,
    }

    # Get manifest etag if not provided
    if etag is None:
        manifest_resp = await client.get("/.well-known/aas.json")
        etag = manifest_resp.json().get("manifest_etag")

    # Step 1: Nonce
    nonce_resp = await get_nonce(client, agent_id, assurance, etag)
    assert nonce_resp.status_code == 200, f"Nonce request failed: {nonce_resp.text}"
    nonce_data = nonce_resp.json()

    nonce_proof = sign_nonce_proof(private_key, nonce_data["nonce"], agent_id, etag)

    transcript_digest = None

    if assurance in ("A1", "A2", "A3"):
        # Step 2: Challenge
        challenge_resp = await client.post(
            "/v1/auth/challenge",
            json={
                "nonce_id": nonce_data["nonce_id"],
                "nonce_proof": nonce_proof,
                "requested_assurance": assurance,
            },
        )
        assert challenge_resp.status_code == 200, f"Challenge request failed: {challenge_resp.text}"
        challenge_data = challenge_resp.json()

        # Solve challenges
        responses = []
        for ch in challenge_data["challenges"]:
            solver = SOLVERS.get(ch["type_id"])
            if solver:
                result = solver(ch["challenge_params"])
                responses.append({"type_id": ch["type_id"], "response": result})

        # Step 3: Verify
        verify_resp = await client.post(
            "/v1/auth/challenge/verify",
            json={
                "challenge_id": challenge_data["challenge_id"],
                "responses": responses,
            },
        )
        assert verify_resp.status_code == 200, f"Challenge verify failed: {verify_resp.text}"
        verify_data = verify_resp.json()
        transcript_digest = verify_data.get("transcript_digest")

    # Step 4: Token
    token_resp = await client.post(
        "/v1/auth/token",
        json={
            "nonce_id": nonce_data["nonce_id"],
            "nonce_proof": nonce_proof,
            "transcript_digest": transcript_digest,
        },
    )
    assert token_resp.status_code == 200, f"Token request failed: {token_resp.text}"
    return token_resp.json()
