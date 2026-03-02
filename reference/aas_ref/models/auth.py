from pydantic import BaseModel, Field

from .enums import AssuranceLevel, ProofFormat, RiskTier


class NonceRequest(BaseModel):
    """Request body for POST /aas/v1/nonce."""
    agent_id: str
    requested_scopes: list[str]
    requested_risk_ceiling: RiskTier
    requested_assurance: AssuranceLevel = AssuranceLevel.A0
    manifest_etag: str | None = None


class NonceResponse(BaseModel):
    """Response for nonce issuance."""
    nonce_id: str
    nonce: str
    expires_at: str
    required_proof_format: ProofFormat


class ChallengeRequest(BaseModel):
    """Request body for POST /aas/v1/challenge."""
    nonce_id: str
    nonce_proof: str
    requested_assurance: AssuranceLevel


class ChallengeResponse(BaseModel):
    """Response containing issued challenge set."""
    challenge_id: str
    challenges: list[dict]
    expires_at: str
    binding_hash: str


class ChallengeVerifyRequest(BaseModel):
    """Request body for POST /aas/v1/challenge/verify."""
    challenge_id: str
    responses: list[dict]


class ChallengeVerifyResponse(BaseModel):
    """Response from challenge verification."""
    verified: bool
    assurance_granted: AssuranceLevel
    transcript_digest: str


class TokenRequest(BaseModel):
    """Request body for POST /aas/v1/token."""
    nonce_id: str
    nonce_proof: str
    transcript_digest: str | None = Field(
        default=None,
        description="Required for A1+ assurance levels."
    )


class TokenResponse(BaseModel):
    """Response for token issuance."""
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    assurance_level: AssuranceLevel
    scopes: list[str]


class AttestationRequest(BaseModel):
    """Request body for POST /aas/v1/attestation."""
    evidence_type: str
    evidence: dict
    nonce_binding: str | None = None


class AttestationResponse(BaseModel):
    """Response from attestation verification."""
    verified: bool
    evidence_type: str
    verified_at: str
