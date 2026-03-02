from fastapi import APIRouter, Depends

from aas_ref.models.enums import ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.deps import get_store
from aas_ref.provider.session.store import SessionStore

router = APIRouter(tags=["auth"])


@router.post(
    "/v1/auth/revoke",
    status_code=204,
    responses={
        404: {"model": ProblemDetail},
        409: {"model": ProblemDetail},
    },
)
async def revoke_token(
    body: dict,
    store: SessionStore = Depends(get_store),
) -> None:
    """Revoke a session token."""
    from aas_ref.provider.app import AASError

    jti = body.get("jti")
    if not jti:
        raise AASError(
            error_code=ErrorCode.INVALID_INPUT,
            title="Invalid request",
            detail="Request body must contain 'jti' field",
        )

    result = await store.revoke_session(jti)

    if result == "not_found":
        raise AASError(
            error_code=ErrorCode.RESOURCE_NOT_FOUND,
            title="Token not found",
            detail=f"No active session found with jti {jti!r}",
        )

    if result == "already_revoked":
        raise AASError(
            error_code=ErrorCode.CONFLICT,
            title="Token already revoked",
            detail=f"Session {jti!r} is already revoked",
        )
