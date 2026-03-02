from fastapi import APIRouter, Depends

from aas_ref.crypto.tokens import issue_delegation_token
from aas_ref.models.delegation import DelegateRequest, DelegateResponse
from aas_ref.models.enums import AssuranceLevel, DelegatedAssuranceLevel, ErrorCode, RiskTier
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.deps import get_config, get_store, require_auth
from aas_ref.provider.session.store import SessionStore

router = APIRouter(tags=["auth"])

_RISK_ORDER = {RiskTier.LOW: 0, RiskTier.MEDIUM: 1, RiskTier.HIGH: 2}

_ASSURANCE_TO_DELEGATED = {
    AssuranceLevel.A0: DelegatedAssuranceLevel.A0_DELEGATED,
    AssuranceLevel.A1: DelegatedAssuranceLevel.A1_DELEGATED,
    AssuranceLevel.A2: DelegatedAssuranceLevel.A2_DELEGATED,
    AssuranceLevel.A3: DelegatedAssuranceLevel.A3_DELEGATED,
    AssuranceLevel.A3_PARTIAL: DelegatedAssuranceLevel.A2_DELEGATED,
}


@router.post(
    "/v1/auth/delegate",
    response_model=DelegateResponse,
    responses={403: {"model": ProblemDetail}},
)
async def create_delegation(
    body: DelegateRequest,
    claims: dict = Depends(require_auth),
    store: SessionStore = Depends(get_store),
    config: ProviderConfig = Depends(get_config),
) -> DelegateResponse:
    """Issue delegation token."""
    from aas_ref.provider.app import AASError

    parent_scopes: list[str] = claims.get("aas:scopes", [])
    parent_risk_ceiling: str = claims.get("aas:risk_ceiling", "low")
    parent_assurance: str = claims.get("aas:assurance_level", "A0")
    delegator_sub: str = claims.get("sub", "")

    # Validate scope is subset of parent's scopes
    parent_scope_set = set(parent_scopes)
    requested_scope_set = set(body.delegated_scope)
    if not requested_scope_set.issubset(parent_scope_set):
        raise AASError(
            error_code=ErrorCode.DELEGATION_SCOPE_VIOLATION,
            title="Scope violation",
            detail=(
                f"Delegated scopes {sorted(requested_scope_set - parent_scope_set)!r} "
                f"exceed parent scopes"
            ),
        )

    # Validate risk ceiling doesn't exceed parent's
    try:
        parent_risk_order = _RISK_ORDER[RiskTier(parent_risk_ceiling)]
    except (ValueError, KeyError):
        parent_risk_order = 0

    try:
        delegated_risk_order = _RISK_ORDER[RiskTier(body.delegated_risk_ceiling)]
    except (ValueError, KeyError):
        delegated_risk_order = 0

    if delegated_risk_order > parent_risk_order:
        raise AASError(
            error_code=ErrorCode.DELEGATION_SCOPE_VIOLATION,
            title="Risk ceiling violation",
            detail=(
                f"Delegated risk ceiling {body.delegated_risk_ceiling!r} "
                f"exceeds parent ceiling {parent_risk_ceiling!r}"
            ),
        )

    # Determine root_sub and delegation path/depth
    # If the parent token itself has delegation claims, we're deepening the chain
    existing_path: list[str] = claims.get("aas:delegation_path", [])
    existing_depth: int = claims.get("aas:delegation_depth", 0)

    if existing_path:
        # Extending an existing delegation chain
        root_sub = claims.get("aas:root_sub", existing_path[0])
        delegation_depth = existing_depth + 1
        delegation_path = existing_path + [delegator_sub]
    else:
        # First delegation from a session token
        root_sub = delegator_sub
        delegation_depth = 1
        delegation_path = [delegator_sub]

    # Check depth limit
    if delegation_depth > config.max_delegation_depth:
        raise AASError(
            error_code=ErrorCode.DELEGATION_DEPTH_EXCEEDED,
            title="Delegation depth exceeded",
            detail=(
                f"Delegation depth {delegation_depth} exceeds maximum "
                f"{config.max_delegation_depth}"
            ),
        )

    # Check for cycles in delegation path
    if body.delegate_agent_id in delegation_path:
        raise AASError(
            error_code=ErrorCode.DELEGATION_VERIFICATION_FAILED,
            title="Delegation cycle detected",
            detail=f"Agent {body.delegate_agent_id!r} already appears in delegation path",
        )

    # Check fan-out limit
    current_fan_out = await store.get_delegation_fan_out(root_sub)
    if current_fan_out >= config.max_delegation_fan_out:
        raise AASError(
            error_code=ErrorCode.DELEGATION_FAN_OUT_EXCEEDED,
            title="Delegation fan-out exceeded",
            detail=(
                f"Fan-out count {current_fan_out} has reached maximum "
                f"{config.max_delegation_fan_out}"
            ),
        )

    # Map parent assurance to delegated assurance level
    try:
        delegated_assurance = _ASSURANCE_TO_DELEGATED[AssuranceLevel(parent_assurance)]
    except (ValueError, KeyError):
        delegated_assurance = DelegatedAssuranceLevel.A0_DELEGATED

    # Issue delegation JWT
    token_str = issue_delegation_token(
        private_key=config.private_key,
        subject=body.delegate_agent_id,
        delegator_sub=delegator_sub,
        root_sub=root_sub,
        delegation_depth=delegation_depth,
        max_delegation_depth=config.max_delegation_depth,
        delegation_fan_out=current_fan_out + 1,
        max_delegation_fan_out=config.max_delegation_fan_out,
        delegated_scope=body.delegated_scope,
        delegated_risk_ceiling=body.delegated_risk_ceiling,
        delegated_assurance=delegated_assurance,
        delegation_path=delegation_path + [body.delegate_agent_id],
        parent_assurance=parent_assurance,
        issuer=config.issuer,
        audience=config.audience,
        ttl_seconds=config.token_ttl_seconds,
        callback_endpoint=body.callback_endpoint,
        manifest_etag=config.manifest_etag,
    )

    # Increment fan-out counter
    await store.increment_delegation_fan_out(root_sub)

    return DelegateResponse(
        delegation_token=token_str,
        expires_in=config.token_ttl_seconds,
    )
