from pydantic import BaseModel, ConfigDict, Field, model_validator

from .enums import (
    AlgorithmName,
    AlgorithmStatus,
    AssuranceLevel,
    AttestationType,
    AuthMethod,
    AuthProfile,
    BehavioralSignalCategory,
    CallbackMechanism,
    CallbackVerification,
    ConformanceLevel,
    DegradationAction,
    AttestationDegradation,
    Environment,
    HashAlgorithm,
    HttpMethod,
    IdentityProof,
    IntentOrigin,
    IntentSourceType,
    NonceAlgorithm,
    ProofFormat,
    RechallengeTrigger,
    ReceiptSigning,
    RiskTier,
    ScoringDimensionName,
    SupportedFlow,
    ThresholdAction,
    TokenFormat,
    TrustTierAssurance,
    WebhookEvent,
)
from .micro_challenge import MicroChallengeConfig


# ---------------------------------------------------------------------------
# Service info
# ---------------------------------------------------------------------------

class ServiceInfo(BaseModel):
    """Service metadata block."""
    name: str = Field(min_length=1)
    base_url: str
    environment: Environment
    contact: str | None = None


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

class AuthConfig(BaseModel):
    """Authentication configuration block."""
    profile: AuthProfile
    methods: list[AuthMethod] = Field(min_length=1)
    scopes_supported: list[str] | None = None


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------

class Operation(BaseModel):
    """A single API operation exposed in the manifest.

    Schema: aas-manifest-v0.6.schema.json #/$defs/operation
    """
    id: str = Field(pattern=r"^[a-z0-9_.-]+$")
    operation_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    description: str = Field(min_length=1)
    path: str = Field(pattern=r"^/")
    method: HttpMethod
    input_schema: str = Field(pattern=r"/schemas/v[0-9]+/")
    output_schema: str = Field(pattern=r"/schemas/v[0-9]+/")
    idempotent: bool
    risk_tier: RiskTier
    requires_human_approval: bool
    minimum_assurance_level: AssuranceLevel | None = None
    supports_async: bool = False
    deprecated: bool = False
    sunset_at: str | None = None
    replacement_operation_id: str | None = Field(
        default=None, pattern=r"^[a-z0-9_.-]+$"
    )

    @model_validator(mode="after")
    def validate_operation_rules(self) -> "Operation":
        # Deprecated operations must have sunset_at
        if self.deprecated and self.sunset_at is None:
            raise ValueError("sunset_at is required when deprecated is true")
        # High-risk operations must require human approval
        if self.risk_tier == RiskTier.HIGH and not self.requires_human_approval:
            raise ValueError("requires_human_approval must be true for high risk_tier operations")
        return self


# ---------------------------------------------------------------------------
# Handshake profile
# ---------------------------------------------------------------------------

class HandshakeProfile(BaseModel):
    """AAS handshake discovery profile.

    Schema: aas-handshake-profile.schema.json
    """
    discovery_url: str
    nonce_challenge_required: bool = True
    supported_flows: list[SupportedFlow] = Field(min_length=1)
    token_ttl_seconds: int = Field(ge=60, le=86400)
    scope_binding_required: bool = True
    risk_ceiling_binding_required: bool = True
    revocation_endpoint: str | None = None
    receipt_signing: ReceiptSigning = ReceiptSigning.HASH_CHAIN


# ---------------------------------------------------------------------------
# AXA assurance profile sub-models
# ---------------------------------------------------------------------------

class AlgorithmEntry(BaseModel):
    """A signature algorithm entry with its conformance status."""
    algorithm: AlgorithmName
    status: AlgorithmStatus
    deprecated_after: str | None = None

    @model_validator(mode="after")
    def validate_deprecated_after(self) -> "AlgorithmEntry":
        if self.status == AlgorithmStatus.DEPRECATED and self.deprecated_after is None:
            raise ValueError("deprecated_after is required when status is 'deprecated'")
        return self


class CanonalizationProfile(BaseModel):
    """Canonicalization and signature algorithm configuration."""
    json_canonicalization: str = Field(default="rfc8785", pattern=r"^rfc8785$")
    signature_algorithms: list[AlgorithmEntry] = Field(min_length=1)
    hash_algorithm: HashAlgorithm = HashAlgorithm.SHA_256
    proof_token_type: str | None = None


class AssuranceLevelRequirement(BaseModel):
    """Per-assurance-level requirements."""
    identity_proof: IdentityProof
    challenge_required: bool
    behavioral_monitoring: bool
    attestation_required: bool
    required_challenge_types: list[str] | None = None
    attestation_types: list[AttestationType] | None = None
    max_token_ttl_seconds: int | None = Field(default=None, ge=60, le=86400)
    risk_ceiling: RiskTier | None = None

    @model_validator(mode="after")
    def validate_attestation_types(self) -> "AssuranceLevelRequirement":
        if self.attestation_required and not self.attestation_types:
            raise ValueError("attestation_types is required when attestation_required is true")
        return self


class AssuranceRequirements(BaseModel):
    """Per-level assurance requirement map."""
    A0: AssuranceLevelRequirement | None = None
    A1: AssuranceLevelRequirement | None = None
    A2: AssuranceLevelRequirement | None = None
    A3: AssuranceLevelRequirement | None = None
    A3_partial: AssuranceLevelRequirement | None = None


class ScoringDimension(BaseModel):
    """One of the two behavioral scoring dimensions."""
    dimension: ScoringDimensionName
    range_min: float = Field(ge=0, le=1)
    range_max: float = Field(ge=0, le=1)
    description: str | None = None


class BehavioralSignal(BaseModel):
    """A single behavioral signal monitored by the provider."""
    signal_id: str = Field(pattern=r"^[a-z0-9_]+$")
    dimension: ScoringDimensionName
    category: BehavioralSignalCategory
    description: str | None = None


class ThresholdActionConfig(BaseModel):
    """Action configuration for a confidence threshold band."""
    min_score: float = Field(ge=0, le=1)
    action: ThresholdAction


class ConfidenceThresholds(BaseModel):
    """Threshold action configuration for each confidence band."""
    high: ThresholdActionConfig
    medium: ThresholdActionConfig
    low: ThresholdActionConfig
    critical: ThresholdActionConfig


class BehavioralPolicy(BaseModel):
    """Behavioral scoring policy."""
    scoring_dimensions: list[ScoringDimension] = Field(min_length=2, max_length=2)
    signals: list[BehavioralSignal] | None = Field(default=None, min_length=1)
    confidence_thresholds: ConfidenceThresholds
    micro_challenge_enabled: bool = False


class RechallengePolicy(BaseModel):
    """Policy controlling when rechallenge is triggered."""
    triggers: list[RechallengeTrigger] = Field(min_length=1)
    grace_window_ms: int = Field(ge=1000, le=10000)
    periodic_interval_seconds: int | None = Field(default=None, ge=300, le=86400)

    @model_validator(mode="after")
    def validate_periodic_interval(self) -> "RechallengePolicy":
        if (
            RechallengeTrigger.PERIODIC in self.triggers
            and self.periodic_interval_seconds is None
        ):
            raise ValueError(
                "periodic_interval_seconds is required when 'periodic' is in triggers"
            )
        return self


class DelegationPolicy(BaseModel):
    """Policy for delegation depth, fan-out, and callback verification."""
    max_delegation_depth: int = Field(ge=1, le=10, default=5)
    max_delegation_fan_out: int = Field(ge=1, le=100, default=20)
    callback_verification: CallbackVerification = CallbackVerification.OPTIONAL
    rechallenge_on_risk_escalation: bool = True


class DegradationPolicy(BaseModel):
    """Policy for graceful degradation when AXA infrastructure is unavailable."""
    on_challenge_infra_failure: DegradationAction
    on_attestation_infra_failure: AttestationDegradation
    grace_period_seconds: int | None = Field(default=None, ge=60, le=3600)

    @model_validator(mode="after")
    def validate_grace_period(self) -> "DegradationPolicy":
        needs_grace = (
            self.on_challenge_infra_failure == DegradationAction.GRACE_PERIOD
            or self.on_attestation_infra_failure == AttestationDegradation.GRACE_PERIOD
        )
        if needs_grace and self.grace_period_seconds is None:
            raise ValueError(
                "grace_period_seconds is required when any degradation action is 'grace_period'"
            )
        return self


class IntentSource(BaseModel):
    """Intent source declaration for A2+ sessions."""
    type: IntentSourceType
    origin: IntentOrigin
    operator_id: str | None = None


class AxaProfile(BaseModel):
    """Agent Execution Assurance (AXA) profile.

    Schema: aas-agent-assurance-v0.6.schema.json
    """
    supported_assurance_levels: list[AssuranceLevel] = Field(min_length=1)
    minimum_assurance_level: AssuranceLevel
    challenge_catalog_uri: str
    challenge_catalog_version: str | None = Field(
        default=None, pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$"
    )
    canonicalization: CanonalizationProfile
    assurance_requirements: AssuranceRequirements | None = None
    behavioral_policy: BehavioralPolicy | None = None
    rechallenge_policy: RechallengePolicy | None = None
    delegation_policy: DelegationPolicy | None = None
    degradation_policy: DegradationPolicy | None = None
    intent_source_required: bool = False

    @model_validator(mode="after")
    def validate_a0_included(self) -> "AxaProfile":
        if AssuranceLevel.A0 not in self.supported_assurance_levels:
            raise ValueError("A0 MUST always be in supported_assurance_levels")
        return self


# ---------------------------------------------------------------------------
# Trust tiers
# ---------------------------------------------------------------------------

class TrustTierConfig(BaseModel):
    """Configuration for a non-unknown trust tier."""
    max_risk_tier: RiskTier
    max_requests_per_minute: int = Field(ge=1)
    required_assurance: TrustTierAssurance


class UnknownTierConfig(BaseModel):
    """Configuration for the unknown trust tier (restricted)."""
    max_risk_tier: str = Field(pattern=r"^(low|medium)$")
    max_requests_per_minute: int = Field(ge=1)
    required_assurance: str = Field(default="anonymous", pattern=r"^anonymous$")


class TrustTiers(BaseModel):
    """Trust tier configuration.

    Schema: aas-agent-trust-tiers.schema.json
    """
    unknown: UnknownTierConfig
    verified: TrustTierConfig
    internal: TrustTierConfig


# ---------------------------------------------------------------------------
# Handshake wire flows
# ---------------------------------------------------------------------------

class AgentAssertionFlow(BaseModel):
    """Wire protocol for the agent assertion (nonce/proof) flow."""
    nonce_endpoint: str
    nonce_algorithm: NonceAlgorithm
    proof_format: ProofFormat
    nonce_ttl_seconds: int | None = Field(default=None, ge=10, le=300)
    manifest_etag_required: bool = False


class DelegationTokenFlow(BaseModel):
    """Wire protocol for delegation token issuance."""
    token_endpoint: str
    token_format: TokenFormat
    required_claims: list[str] = Field(min_length=1)
    max_delegation_depth: int | None = Field(default=None, ge=1, le=10)
    max_delegation_fan_out: int | None = Field(default=None, ge=1, le=100)
    jwks_uri: str | None = None
    callback_verification_endpoint: str | None = None

    @model_validator(mode="after")
    def validate_jwt_requires_jwks(self) -> "DelegationTokenFlow":
        if self.token_format == TokenFormat.JWT and self.jwks_uri is None:
            raise ValueError("jwks_uri is required when token_format is 'jwt'")
        return self


class StepUpApprovalFlow(BaseModel):
    """Wire protocol for human step-up approval."""
    approval_endpoint: str
    callback_mechanism: CallbackMechanism
    polling_endpoint: str | None = None
    webhook_events: list[WebhookEvent] | None = Field(default=None, min_length=1)
    approval_ttl_seconds: int | None = Field(default=None, ge=60, le=86400)

    @model_validator(mode="after")
    def validate_callback_mechanism(self) -> "StepUpApprovalFlow":
        if self.callback_mechanism == CallbackMechanism.POLLING and self.polling_endpoint is None:
            raise ValueError("polling_endpoint is required when callback_mechanism is 'polling'")
        if self.callback_mechanism == CallbackMechanism.WEBHOOK and not self.webhook_events:
            raise ValueError("webhook_events is required when callback_mechanism is 'webhook'")
        return self


class RevocationFlow(BaseModel):
    """Wire protocol for token revocation."""
    revoke_endpoint: str
    request_body_field: str = "jti"
    success_status: int = 204
    not_found_status: int = 404
    already_revoked_status: int = 409


class AxaChallengeFlow(BaseModel):
    """Wire protocol for AXA challenge issuance and verification."""
    challenge_endpoint: str
    verify_endpoint: str
    supported_challenge_types: list[str] = Field(
        min_length=2, description="MUST include compute_chain and schema_transform"
    )
    challenge_ttl_seconds: int = Field(ge=10, le=300, default=60)
    max_challenges_per_set: int | None = Field(default=None, ge=1, le=10)
    rechallenge_grace_window_ms: int | None = Field(default=None, ge=1000, le=10000)
    micro_challenge: MicroChallengeConfig | None = None


class AxaAttestationFlow(BaseModel):
    """Wire protocol for AXA attestation evidence submission."""
    attestation_endpoint: str
    supported_evidence_types: list[str] = Field(min_length=1)
    max_evidence_age_seconds: int | None = Field(default=None, ge=60, le=86400)
    nonce_binding_required: bool = True


class HandshakeFlows(BaseModel):
    """Container for all protocol flows."""
    agent_assertion: AgentAssertionFlow | None = None
    delegation_token: DelegationTokenFlow | None = None
    step_up_approval: StepUpApprovalFlow | None = None
    revocation: RevocationFlow | None = None
    axa_challenge: AxaChallengeFlow | None = None
    axa_attestation: AxaAttestationFlow | None = None


class HandshakeWire(BaseModel):
    """AAS handshake wire protocol document.

    Schema: aas-handshake-wire-v0.6.schema.json
    """
    protocol_version: str = Field(pattern=r"^[0-9]+\.[0-9]+$")
    flows: HandshakeFlows


# ---------------------------------------------------------------------------
# Optional manifest extensions
# ---------------------------------------------------------------------------

class ChangePolicy(BaseModel):
    """Compatibility and deprecation change policy."""
    deprecation_window_days: int = Field(ge=1)
    compatibility_sla_days: int = Field(ge=1)
    breaking_change_freeze_days: int = Field(ge=0)


class ComplianceProfile(BaseModel):
    """Compliance metadata."""
    data_residency_regions: list[str] = Field(min_length=1)
    retention_days: int = Field(ge=1)
    pii_handling: str


# ---------------------------------------------------------------------------
# Full manifest
# ---------------------------------------------------------------------------

class Manifest(BaseModel):
    """AAS Service Manifest v0.6.

    Schema: aas-manifest-v0.6.schema.json
    """
    model_config = ConfigDict(populate_by_name=True)

    standard: str = Field(default="AAS", pattern=r"^AAS$")
    version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    conformance_level: ConformanceLevel
    manifest_ttl_seconds: int | None = Field(default=None, ge=0)
    manifest_etag: str | None = Field(default=None, min_length=1)
    service: ServiceInfo
    auth: AuthConfig
    operations: list[Operation] = Field(min_length=1)
    handshake: HandshakeProfile

    # Optional profile sections
    axa_profile: AxaProfile | None = None
    trust_tiers: TrustTiers | None = None
    economic_controls: dict | None = None
    portability_profile: dict | None = None
    slos: dict | None = None
    change_policy: ChangePolicy | None = None
    compliance_profile: ComplianceProfile | None = None
    threat_model_uri: str | None = None
    threat_model_sha256: str | None = Field(
        default=None, pattern=r"^[a-f0-9]{64}$"
    )
    certification: dict | None = None

    @model_validator(mode="after")
    def validate_conformance_rules(self) -> "Manifest":
        level = self.conformance_level

        # operational and governed require trust_tiers, economic_controls, slos,
        # axa_profile, manifest_etag
        if level in (ConformanceLevel.OPERATIONAL, ConformanceLevel.GOVERNED):
            missing = []
            if self.trust_tiers is None:
                missing.append("trust_tiers")
            if self.economic_controls is None:
                missing.append("economic_controls")
            if self.slos is None:
                missing.append("slos")
            if self.axa_profile is None:
                missing.append("axa_profile")
            if self.manifest_etag is None:
                missing.append("manifest_etag")
            if missing:
                raise ValueError(
                    f"conformance_level '{level}' requires: {', '.join(missing)}"
                )

        # governed additionally requires portability, change_policy, compliance,
        # threat model, and certification
        if level == ConformanceLevel.GOVERNED:
            missing = []
            if self.portability_profile is None:
                missing.append("portability_profile")
            if self.change_policy is None:
                missing.append("change_policy")
            if self.compliance_profile is None:
                missing.append("compliance_profile")
            if self.threat_model_uri is None:
                missing.append("threat_model_uri")
            if self.threat_model_sha256 is None:
                missing.append("threat_model_sha256")
            if self.certification is None:
                missing.append("certification")
            if missing:
                raise ValueError(
                    f"conformance_level 'governed' requires: {', '.join(missing)}"
                )

        # api-key-dev-only profile only allowed in local/dev environments
        if self.auth.profile == AuthProfile.API_KEY_DEV:
            if self.service.environment not in (Environment.LOCAL, Environment.DEV):
                raise ValueError(
                    "auth profile 'api-key-dev-only' is only allowed for local/dev environments"
                )

        return self
