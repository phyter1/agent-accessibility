from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from aas_ref.crypto.tokens import verify_session_token
from aas_ref.models.enums import AssuranceLevel, ErrorCode
from aas_ref.provider.audit.chain import AuditChain
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.session.behavioral import BehavioralScorer
from aas_ref.provider.session.store import SessionStore

security = HTTPBearer()

# Assurance level ordering for comparison
_ASSURANCE_ORDER = {
    AssuranceLevel.A0: 0,
    AssuranceLevel.A1: 1,
    AssuranceLevel.A2: 2,
    AssuranceLevel.A3: 3,
    AssuranceLevel.A3_PARTIAL: 2,  # Treat partial A3 as A2 equivalent for gate purposes
}


async def get_store(request: Request) -> SessionStore:
    return request.app.state.store


async def get_config(request: Request) -> ProviderConfig:
    return request.app.state.config


async def get_audit(request: Request) -> AuditChain:
    return request.app.state.audit


async def get_scorer(request: Request) -> BehavioralScorer:
    return request.app.state.scorer


async def require_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(security),
) -> dict:
    """
    Validate Bearer token. Returns decoded claims.
    Checks: signature, expiry, revocation.
    """
    from aas_ref.provider.app import AASError

    config: ProviderConfig = request.app.state.config
    store: SessionStore = request.app.state.store
    token = credentials.credentials

    try:
        claims = verify_session_token(
            token=token,
            public_key=config.public_key,
            issuer=config.issuer,
            audience=config.audience,
        )
    except ValueError as exc:
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Authentication failed",
            detail=str(exc),
        ) from exc

    jti = claims.get("jti")
    if jti and await store.is_revoked(jti):
        raise AASError(
            error_code=ErrorCode.AUTHENTICATION_FAILED,
            title="Authentication failed",
            detail="Token has been revoked",
        )

    return claims


def require_assurance(min_assurance: str):
    """Factory: returns a Depends that checks claims have sufficient assurance level."""

    async def _require(
        claims: dict = Depends(require_auth),
        config: ProviderConfig = Depends(get_config),
    ) -> dict:
        from aas_ref.provider.app import AASError

        token_level = claims.get("aas:assurance_level", "A0")
        try:
            token_order = _ASSURANCE_ORDER.get(AssuranceLevel(token_level), 0)
        except ValueError:
            token_order = 0

        try:
            required_order = _ASSURANCE_ORDER.get(AssuranceLevel(min_assurance), 0)
        except ValueError:
            required_order = 0

        if token_order < required_order:
            raise AASError(
                error_code=ErrorCode.ASSURANCE_INSUFFICIENT,
                title="Assurance level insufficient",
                detail=f"Operation requires assurance level {min_assurance}, token has {token_level}",
            )

        return claims

    return _require
