from fastapi import APIRouter, Depends

from aas_ref.crypto.tokens import issue_session_token
from aas_ref.models.auth import TokenRequest, TokenResponse
from aas_ref.models.enums import AssuranceLevel, ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.deps import get_config, get_scorer, get_store
from aas_ref.provider.session.behavioral import BehavioralScorer
from aas_ref.provider.session.store import SessionStore

import jwt as pyjwt

router = APIRouter(tags=["auth"])


@router.post(
    "/v1/auth/token",
    response_model=TokenResponse,
    responses={
        400: {"model": ProblemDetail},
        401: {"model": ProblemDetail},
    },
)
async def request_token(
    body: TokenRequest,
    store: SessionStore = Depends(get_store),
    config: ProviderConfig = Depends(get_config),
    scorer: BehavioralScorer = Depends(get_scorer),
) -> TokenResponse:
    """Issue session token."""
    from aas_ref.provider.app import AASError

    # Look up nonce
    nonce_record = await store.get_nonce(body.nonce_id)
    if nonce_record is None:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Nonce expired or not found",
            detail=f"Nonce {body.nonce_id!r} does not exist or has expired",
        )

    # Verify nonce hasn't been used already
    if nonce_record.used:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Nonce already used",
            detail=f"Nonce {body.nonce_id!r} has already been consumed",
        )

    # Verify nonce proof (same lenient approach as challenge route)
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

    # For A1+ assurance, verify transcript_digest
    requested_assurance = nonce_record.requested_assurance
    challenge_id: str | None = None
    transcript_digest: str | None = None

    if requested_assurance in (AssuranceLevel.A1, AssuranceLevel.A2, AssuranceLevel.A3):
        if not body.transcript_digest:
            raise AASError(
                error_code=ErrorCode.AUTHENTICATION_FAILED,
                title="Transcript digest required",
                detail=f"Assurance level {requested_assurance} requires transcript_digest",
            )

        # Find a verified challenge for this nonce
        # We search challenges by nonce_id
        found_challenge = None
        async with store._lock:
            for rec in store._challenges.values():
                if (
                    rec.nonce_id == body.nonce_id
                    and rec.verified
                    and rec.transcript_digest == body.transcript_digest
                ):
                    found_challenge = rec
                    break

        if found_challenge is None:
            raise AASError(
                error_code=ErrorCode.AUTHENTICATION_FAILED,
                title="Transcript digest mismatch",
                detail="Provided transcript_digest does not match a verified challenge for this nonce",
            )

        challenge_id = found_challenge.challenge_id
        transcript_digest = found_challenge.transcript_digest

    # Mark nonce as used
    await store.mark_nonce_used(body.nonce_id)

    # Issue JWT
    token_str = issue_session_token(
        private_key=config.private_key,
        subject=nonce_record.agent_id,
        issuer=config.issuer,
        audience=config.audience,
        assurance_level=requested_assurance,
        scopes=nonce_record.requested_scopes,
        risk_ceiling=nonce_record.requested_risk_ceiling,
        ttl_seconds=config.token_ttl_seconds,
    )

    # Decode to get jti for session record
    decoded = pyjwt.decode(
        token_str,
        options={"verify_signature": False, "verify_exp": False},
        algorithms=["EdDSA"],
    )
    jti = decoded["jti"]

    # Check for token replay
    if await store.check_replay(jti):
        raise AASError(
            error_code=ErrorCode.IDEMPOTENCY_CONFLICT,
            title="Token replay detected",
            detail="This token JTI has already been issued",
        )

    # Create baseline for A2+
    baseline_id: str | None = None
    if requested_assurance in (AssuranceLevel.A2, AssuranceLevel.A3):
        baseline = scorer.create_baseline(jti)
        baseline_id = baseline.baseline_id

    # Create session record using the JWT jti as the session_id
    # so revocation and session lookups by jti work correctly
    await store.create_session(
        agent_id=nonce_record.agent_id,
        assurance_level=requested_assurance,
        scopes=nonce_record.requested_scopes,
        risk_ceiling=nonce_record.requested_risk_ceiling,
        nonce_id=body.nonce_id,
        challenge_id=challenge_id,
        transcript_digest=transcript_digest,
        ttl_seconds=config.token_ttl_seconds,
        baseline_id=baseline_id,
        session_id=jti,
    )

    # Add to replay cache
    await store.add_to_replay_cache(jti)

    return TokenResponse(
        access_token=token_str,
        token_type="Bearer",
        expires_in=config.token_ttl_seconds,
        assurance_level=requested_assurance,
        scopes=nonce_record.requested_scopes,
    )
