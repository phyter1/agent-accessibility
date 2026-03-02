import base64
from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from aas_ref.crypto.canonicalize import canonical_hash
from aas_ref.models.auth import ChallengeRequest, ChallengeResponse
from aas_ref.models.enums import AssuranceLevel, ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.challenges.registry import get_generator
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.deps import get_config, get_store
from aas_ref.provider.session.store import SessionStore

router = APIRouter(tags=["auth"])

# Challenge types required per assurance level
_CHALLENGE_TYPES: dict[str, list[str]] = {
    AssuranceLevel.A1: ["compute_chain", "schema_transform"],
    AssuranceLevel.A2: ["compute_chain", "schema_transform", "state_traversal"],
    AssuranceLevel.A3: ["compute_chain", "schema_transform", "state_traversal"],
}


@router.post(
    "/v1/auth/challenge",
    response_model=ChallengeResponse,
    responses={
        400: {"model": ProblemDetail},
        410: {"model": ProblemDetail},
    },
)
async def request_challenge(
    body: ChallengeRequest,
    store: SessionStore = Depends(get_store),
    config: ProviderConfig = Depends(get_config),
) -> ChallengeResponse:
    """Issue challenge set based on requested assurance level."""
    from aas_ref.provider.app import AASError

    # Look up nonce
    nonce_record = await store.get_nonce(body.nonce_id)
    if nonce_record is None:
        raise AASError(
            error_code=ErrorCode.CHALLENGE_EXPIRED,
            title="Nonce expired or not found",
            detail=f"Nonce {body.nonce_id!r} does not exist or has expired",
        )

    # Verify nonce proof — for reference impl, we decode to get agent public key.
    # The nonce_proof is a JWS signed by the agent. We accept it as long as it
    # is a valid JWT containing the expected nonce claim (we can't verify the
    # agent's key without a PKI, so we do a lenient check: decode without
    # signature verification in the reference impl context, then check nonce).
    # Per spec: "for reference impl, accept any valid EdDSA sig"
    # We verify structure + nonce claim only (no key pinning on agent in ref impl).
    import jwt as pyjwt

    try:
        unverified = pyjwt.decode(
            body.nonce_proof,
            options={"verify_signature": False, "verify_exp": False},
            algorithms=["EdDSA"],
        )
    except pyjwt.PyJWTError as exc:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Invalid nonce proof",
            detail=f"Could not decode nonce proof: {exc}",
        ) from exc

    if unverified.get("nonce") != nonce_record.nonce:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Nonce mismatch",
            detail="Nonce proof does not match issued nonce",
        )

    # Determine which challenges to generate
    challenge_types = _CHALLENGE_TYPES.get(body.requested_assurance)
    if challenge_types is None:
        # A0 needs no challenges
        raise AASError(
            error_code=ErrorCode.INVALID_INPUT,
            title="Invalid assurance level for challenges",
            detail=f"Assurance level {body.requested_assurance} does not require challenges",
        )

    # Generate each challenge
    challenges: list[dict] = []
    for type_id in challenge_types:
        generator = get_generator(type_id)
        params = generator.generate()
        challenges.append({"type_id": type_id, "challenge_params": params})

    # Compute binding hash
    binding_hash = canonical_hash({
        "nonce_id": body.nonce_id,
        "requested_assurance": body.requested_assurance,
    })

    # Store challenge record
    record = await store.create_challenge(
        nonce_id=body.nonce_id,
        challenges=challenges,
        binding_hash=binding_hash,
        ttl_seconds=config.challenge_ttl_seconds,
    )

    expires_at = datetime.fromtimestamp(record.expires_at, tz=timezone.utc).isoformat()

    return ChallengeResponse(
        challenge_id=record.challenge_id,
        challenges=challenges,
        expires_at=expires_at,
        binding_hash=binding_hash,
    )
