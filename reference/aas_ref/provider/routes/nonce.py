from fastapi import APIRouter, Depends
from datetime import datetime, timezone

from aas_ref.models.auth import NonceRequest, NonceResponse
from aas_ref.models.enums import ErrorCode, ProofFormat
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.deps import get_config, get_store
from aas_ref.provider.session.store import SessionStore

router = APIRouter(tags=["auth"])


@router.post(
    "/v1/auth/nonce",
    response_model=NonceResponse,
    responses={409: {"model": ProblemDetail}},
)
async def request_nonce(
    body: NonceRequest,
    store: SessionStore = Depends(get_store),
    config: ProviderConfig = Depends(get_config),
) -> NonceResponse:
    """Issue a nonce for agent authentication."""
    from aas_ref.provider.app import AASError

    # Validate manifest_etag if provided
    if body.manifest_etag is not None and body.manifest_etag != config.manifest_etag:
        raise AASError(
            error_code=ErrorCode.MANIFEST_STALE,
            title="Manifest stale",
            detail=(
                f"Provided manifest_etag {body.manifest_etag!r} does not match "
                f"current etag {config.manifest_etag!r}"
            ),
        )

    record = await store.create_nonce(
        agent_id=body.agent_id,
        requested_scopes=body.requested_scopes,
        requested_risk_ceiling=body.requested_risk_ceiling,
        requested_assurance=body.requested_assurance,
        manifest_etag=body.manifest_etag,
        ttl_seconds=config.nonce_ttl_seconds,
    )

    expires_at = datetime.fromtimestamp(record.expires_at, tz=timezone.utc).isoformat()

    return NonceResponse(
        nonce_id=record.nonce_id,
        nonce=record.nonce,
        expires_at=expires_at,
        required_proof_format=ProofFormat.JWS_COMPACT,
    )
