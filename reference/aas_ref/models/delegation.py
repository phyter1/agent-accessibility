from pydantic import BaseModel, ConfigDict, Field

from .enums import AssuranceLevel, DelegatedAssuranceLevel, RiskTier


class DelegateRequest(BaseModel):
    """Request body for POST /aas/v1/delegate."""
    delegate_agent_id: str
    delegated_scope: list[str]
    delegated_risk_ceiling: RiskTier
    callback_endpoint: str | None = None


class DelegateResponse(BaseModel):
    """Response for delegation token issuance."""
    delegation_token: str
    expires_in: int


class CallbackVerifyRequest(BaseModel):
    """Request body for delegation callback verification."""
    delegation_token: str
    callback_nonce: str


class CallbackVerifyResponse(BaseModel):
    """Response from delegation callback verification."""
    verified: bool
    verified_at: str


class DelegationTokenClaims(BaseModel):
    """Decoded JWT claims from a delegation token.

    Schema: aas-delegation-v0.6.schema.json
    All aas: prefixed claims are represented with aliases.
    """
    model_config = ConfigDict(populate_by_name=True)

    sub: str = Field(min_length=1, description="Immediate caller (delegated sub-agent)")
    aas_delegator_sub: str = Field(
        alias="aas:delegator_sub",
        min_length=1,
        description="Parent agent that issued the delegation",
    )
    aas_root_sub: str = Field(
        alias="aas:root_sub",
        min_length=1,
        description="Root orchestrator at top of delegation chain",
    )
    aas_delegation_depth: int = Field(
        alias="aas:delegation_depth",
        ge=1,
        le=10,
        description="Current depth in delegation chain",
    )
    aas_max_delegation_depth: int = Field(
        alias="aas:max_delegation_depth",
        ge=1,
        le=10,
        default=5,
        description="Provider-enforced max depth",
    )
    aas_delegation_fan_out: int = Field(
        alias="aas:delegation_fan_out",
        ge=1,
        le=100,
        description="Current active delegated sessions count from root",
    )
    aas_max_delegation_fan_out: int = Field(
        alias="aas:max_delegation_fan_out",
        ge=1,
        le=100,
        default=20,
        description="Provider-enforced ceiling on concurrent delegated sessions",
    )
    aas_delegated_scope: list[str] = Field(
        alias="aas:delegated_scope",
        min_length=1,
        description="Scopes delegated. Must be subset of parent scope.",
    )
    aas_delegated_risk_ceiling: RiskTier = Field(
        alias="aas:delegated_risk_ceiling",
        description="Max risk tier for delegated operations",
    )
    aas_delegated_assurance: DelegatedAssuranceLevel = Field(
        alias="aas:delegated_assurance",
        description="Assurance level of the delegated session",
    )
    aas_delegation_path: list[str] = Field(
        alias="aas:delegation_path",
        min_length=1,
        description="Ordered agent IDs in delegation chain (no duplicates)",
    )
    aas_parent_assurance: AssuranceLevel | None = Field(
        default=None,
        alias="aas:parent_assurance",
        description="Assurance level of the delegating parent",
    )
    aas_callback_endpoint: str | None = Field(
        default=None,
        alias="aas:callback_endpoint",
        description="Callback endpoint on orchestrator for verification",
    )
    aas_manifest_etag: str | None = Field(
        default=None,
        alias="aas:manifest_etag",
        description="Manifest etag the root agent was operating against",
    )

    # Standard JWT claims
    iss: str | None = None
    aud: str | None = None
    exp: int | None = None
    nbf: int | None = None
    iat: int | None = None
    jti: str | None = Field(default=None, min_length=8)
