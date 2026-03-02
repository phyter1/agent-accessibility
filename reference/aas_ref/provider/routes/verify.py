from fastapi import APIRouter, Depends

from aas_ref.crypto.canonicalize import canonical_hash
from aas_ref.models.auth import ChallengeVerifyRequest, ChallengeVerifyResponse
from aas_ref.models.enums import AssuranceLevel, ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.challenges.registry import get_verifier
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.deps import get_config, get_store
from aas_ref.provider.session.store import SessionStore

router = APIRouter(tags=["auth"])

# Map number of verified challenges back to assurance level
_CHALLENGE_TYPE_TO_ASSURANCE: dict[tuple, str] = {
    ("compute_chain", "schema_transform"): AssuranceLevel.A1,
    ("compute_chain", "schema_transform", "state_traversal"): AssuranceLevel.A2,
}


@router.post(
    "/v1/auth/challenge/verify",
    response_model=ChallengeVerifyResponse,
    responses={400: {"model": ProblemDetail}},
)
async def verify_challenge(
    body: ChallengeVerifyRequest,
    store: SessionStore = Depends(get_store),
    config: ProviderConfig = Depends(get_config),
) -> ChallengeVerifyResponse:
    """Verify challenge responses."""
    from aas_ref.provider.app import AASError

    # Look up challenge record
    challenge_record = await store.get_challenge(body.challenge_id)
    if challenge_record is None:
        raise AASError(
            error_code=ErrorCode.CHALLENGE_EXPIRED,
            title="Challenge expired or not found",
            detail=f"Challenge {body.challenge_id!r} does not exist or has expired",
        )

    stored_challenges: list[dict] = challenge_record.challenges
    responses: list[dict] = body.responses

    # Index responses by type_id for lookup
    response_map: dict[str, dict] = {}
    for resp in responses:
        type_id = resp.get("type_id")
        if type_id:
            response_map[type_id] = resp.get("response", {})

    # Verify each challenge
    all_passed = True
    verified_types: list[str] = []
    for challenge in stored_challenges:
        type_id = challenge.get("type_id")
        params = challenge.get("challenge_params", {})
        agent_response = response_map.get(type_id, {})

        try:
            verifier = get_verifier(type_id)
            passed = verifier.verify(params, agent_response)
        except KeyError:
            passed = False

        if passed:
            verified_types.append(type_id)
        else:
            all_passed = False

    # Determine granted assurance level
    verified_key = tuple(sorted(verified_types))
    # Match by the set of types verified
    assurance_granted = AssuranceLevel.A0
    for types_tuple, level in _CHALLENGE_TYPE_TO_ASSURANCE.items():
        if set(types_tuple) == set(verified_types):
            assurance_granted = level
            break

    if not all_passed:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Challenge verification failed",
            detail=f"Not all challenges passed. Verified: {sorted(verified_types)}",
        )

    # Compute transcript digest over all challenge/response pairs
    transcript_data = {
        "challenge_id": body.challenge_id,
        "challenges": stored_challenges,
        "responses": body.responses,
        "verified_types": sorted(verified_types),
    }
    transcript_digest = canonical_hash(transcript_data)

    # Mark challenge as verified in store — only reached when all_passed is True
    await store.mark_challenge_verified(body.challenge_id, transcript_digest)

    return ChallengeVerifyResponse(
        verified=True,
        assurance_granted=assurance_granted,
        transcript_digest=transcript_digest,
    )
