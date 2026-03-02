from pydantic import BaseModel, Field, model_validator

from .enums import (
    ActorType,
    AnyAssuranceLevel,
    CallbackResult,
    Decision,
    EventType,
    Outcome,
    RechallengeTrigger,
    RiskTier,
    ThresholdAction,
)


class BehavioralConfidenceSnapshot(BaseModel):
    """Point-in-time behavioral confidence scores.

    Schema: aas-audit-event-v0.6.schema.json #/$defs/behavioralConfidenceSnapshot
    """
    session_authenticity: float = Field(ge=0, le=1)
    autonomous_operation: float = Field(ge=0, le=1)
    threshold_action: ThresholdAction
    signals_summary: dict | None = None


class DelegationEventContext(BaseModel):
    """Delegation-specific context for audit events.

    Schema: aas-audit-event-v0.6.schema.json #/$defs/delegationEventContext
    """
    delegator_sub: str | None = None
    delegate_sub: str | None = None
    root_sub: str | None = None
    delegation_depth: int | None = Field(default=None, ge=0, le=10)
    delegation_fan_out: int | None = Field(default=None, ge=0, le=100)
    delegated_scope: list[str] | None = None
    callback_result: CallbackResult | None = None


class AxaEventContext(BaseModel):
    """AXA-specific context for an audit event.

    Schema: aas-audit-event-v0.6.schema.json #/$defs/axaEventContext
    """
    assurance_level: AnyAssuranceLevel | None = None
    proof_id: str | None = None
    transcript_digest: str | None = Field(
        default=None,
        pattern=r"^[a-f0-9]{64}$",
        description="SHA-256 hex digest of challenge transcript",
    )
    behavioral_confidence: BehavioralConfidenceSnapshot | None = None
    delegation_context: DelegationEventContext | None = None
    rechallenge_reason: RechallengeTrigger | None = None
    challenge_type: str | None = Field(default=None, pattern=r"^[a-z0-9_]+$")
    micro_challenge_type: str | None = None


class AuditEvent(BaseModel):
    """An immutable audit event in the hash-chained audit log.

    Schema: aas-audit-event-v0.6.schema.json
    """
    event_id: str = Field(min_length=8)
    timestamp: str
    correlation_id: str = Field(min_length=8)
    actor_type: ActorType
    actor_id: str = Field(min_length=1)
    event_type: EventType
    operation_id: str | None = Field(
        default=None,
        pattern=r"^[a-z0-9_.-]+$",
        description="Required for operation_* event types",
    )
    risk_tier: RiskTier | None = None
    decision: Decision | None = None
    outcome: Outcome
    approver_id: str | None = None
    event_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    prev_event_hash: str = Field(pattern=r"^(genesis|[a-f0-9]{64})$")
    details: dict | None = None
    axa_context: AxaEventContext | None = None

    @model_validator(mode="after")
    def validate_conditional_rules(self) -> "AuditEvent":
        # Approved decisions require an approver_id
        if self.decision == Decision.APPROVED and self.approver_id is None:
            raise ValueError("approver_id is required when decision is 'approved'")

        # AXA event types require axa_context
        if self.event_type.value.startswith("axa_") and self.axa_context is None:
            raise ValueError(
                f"axa_context is required for event_type '{self.event_type}'"
            )

        return self
