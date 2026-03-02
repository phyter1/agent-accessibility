import json

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.responses import JSONResponse

from aas_ref.models.enums import ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.models.tasks import DeleteAccountRequest
from aas_ref.provider.deps import get_scorer, get_store, require_assurance
from aas_ref.provider.session.behavioral import BehavioralScorer
from aas_ref.provider.session.micro_challenge import MicroChallengeManager
from aas_ref.provider.session.store import SessionStore

router = APIRouter(tags=["accounts"])

# Shared micro-challenge manager for the reference implementation
_micro_manager = MicroChallengeManager()

# In-memory active micro-challenge storage: jti -> challenge dict
_active_micro_challenges: dict[str, dict] = {}


@router.delete(
    "/v1/accounts/{account_id}",
    responses={
        202: {"description": "Micro-challenge required"},
        403: {"model": ProblemDetail},
        204: {"description": "Account deletion accepted"},
    },
)
async def delete_account(
    account_id: str,
    request: Request,
    x_aas_micro_challenge_proof: str | None = Header(default=None),
    claims: dict = Depends(require_assurance("A2")),
    store: SessionStore = Depends(get_store),
    scorer: BehavioralScorer = Depends(get_scorer),
) -> Response:
    """High-risk operation. Requires A2 assurance and micro-challenge verification."""
    from aas_ref.provider.app import AASError

    # Verify accounts.delete scope
    scopes: list[str] = claims.get("aas:scopes", [])
    if "accounts.delete" not in scopes:
        raise AASError(
            error_code=ErrorCode.AUTHORIZATION_DENIED,
            title="Insufficient scope",
            detail="Operation requires 'accounts.delete' scope",
        )

    jti: str = claims.get("jti", "")

    # Retrieve session record for micro-challenge generation
    session = await store.get_session(jti)

    if x_aas_micro_challenge_proof is None:
        # No proof provided — issue micro-challenge, return 202
        if session is not None:
            challenge = _micro_manager.generate(session)
        else:
            # Fallback: create an empty-session challenge
            from aas_ref.provider.session.store import SessionRecord
            import time
            dummy = SessionRecord(
                session_id=jti,
                agent_id=claims.get("sub", ""),
                assurance_level=claims.get("aas:assurance_level", "A2"),
                scopes=scopes,
                risk_ceiling=claims.get("aas:risk_ceiling", "high"),
                created_at=time.time(),
                expires_at=time.time() + 900,
                nonce_id="",
            )
            challenge = _micro_manager.generate(dummy)

        # Store the challenge keyed by jti
        _active_micro_challenges[jti] = challenge

        return JSONResponse(
            status_code=202,
            content={
                "status": "micro_challenge_required",
                "account_id": account_id,
                "micro_challenge": challenge,
            },
        )

    # Proof provided — verify it
    try:
        proof = json.loads(x_aas_micro_challenge_proof)
    except (json.JSONDecodeError, TypeError) as exc:
        raise AASError(
            error_code=ErrorCode.INVALID_INPUT,
            title="Invalid micro-challenge proof",
            detail=f"Could not parse X-AAS-Micro-Challenge-Proof header as JSON: {exc}",
        ) from exc

    stored_challenge = _active_micro_challenges.get(jti)
    if stored_challenge is None:
        raise AASError(
            error_code=ErrorCode.PRECONDITION_FAILED,
            title="No active micro-challenge",
            detail="No micro-challenge was issued for this session",
        )

    if session is None:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Session not found",
            detail="Cannot verify micro-challenge: session not found or expired",
        )

    passed = _micro_manager.verify(session, stored_challenge, proof)
    if not passed:
        raise AASError(
            error_code=ErrorCode.INVALID_APPROVAL,
            title="Micro-challenge verification failed",
            detail="Provided proof does not satisfy the micro-challenge",
        )

    # Clean up challenge
    _active_micro_challenges.pop(jti, None)

    # Record operation in session history for future micro-challenges
    import uuid
    op_id = str(uuid.uuid4())
    await store.record_operation(jti, {
        "op_id": op_id,
        "operation": "accounts.delete",
        "account_id": account_id,
    })

    # Emit audit event
    audit = request.app.state.audit
    audit.append(
        actor_type="agent",
        actor_id=claims.get("sub", ""),
        event_type="operation_executed",
        outcome="success",
        operation_id=op_id,
        risk_tier="high",
        decision="executed",
        details={"account_id": account_id, "operation": "accounts.delete"},
        axa_context={"assurance_level": claims.get("aas:assurance_level", "A2")},
    )

    return Response(status_code=204)
