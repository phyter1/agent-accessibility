from typing import Any

from pydantic import BaseModel, Field


class MicroChallengePayload(BaseModel):
    """Payload issued to an agent for a micro-challenge at a high-risk decision point."""
    request_id: str
    prove_items: list[str] = Field(min_length=1, description="Operation IDs to prove")
    state_derivation: dict | None = None
    session_binding: str
    time_limit_ms: int = 2000


class MicroChallengeProof(BaseModel):
    """Agent's response proof for a micro-challenge."""
    request_id: str
    proven_items: dict[str, Any] = Field(description="op_id -> proof value mapping")
    state_derivation_result: str | None = None
    binding_signature: str


class MicroChallengeConfig(BaseModel):
    """Configuration for micro-challenges in the handshake wire protocol.

    Schema: aas-handshake-wire-v0.6.schema.json #/$defs/microChallengeConfig
    """
    enabled: bool
    trigger_risk_levels: list[str] = Field(min_length=1)
    time_limit_ms: int | None = Field(default=None, ge=500, le=5000)
    min_prove_items: int | None = Field(default=None, ge=1, le=5)
    require_state_derivation: bool = True
