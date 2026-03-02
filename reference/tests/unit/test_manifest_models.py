"""
Unit tests for aas_ref.models.manifest model validators.

Coverage targets:
  - lines 90-95: Operation.validate_operation_rules — deprecated without sunset_at,
                  high risk_tier without requires_human_approval
  - lines 129-131: AlgorithmEntry.validate_deprecated_after — deprecated status without date
  - lines 155-157: AssuranceLevelRequirement.validate_attestation_types — required without types
  - lines 215-222: RechallengePolicy.validate_periodic_interval — PERIODIC trigger without interval
  - lines 241-249: DegradationPolicy.validate_grace_period — grace_period action without seconds
  - lines 280-282: AxaProfile.validate_a0_included — A0 absent from supported levels
  - lines 338-340: DelegationTokenFlow.validate_jwt_requires_jwks — JWT format without jwks_uri
  - lines 353-357: StepUpApprovalFlow.validate_callback_mechanism — polling/webhook missing fields
  - lines 464-513: Manifest.validate_conformance_rules — operational/governed missing required fields,
                    governed additional requirements, api-key-dev-only in wrong environment
"""
import pytest
from pydantic import ValidationError

from aas_ref.models.manifest import (
    AlgorithmEntry,
    AssuranceLevelRequirement,
    AxaProfile,
    AxaChallengeFlow,
    CanonalizationProfile,
    DegradationPolicy,
    DelegationTokenFlow,
    Manifest,
    Operation,
    RechallengePolicy,
    StepUpApprovalFlow,
)
from aas_ref.models.enums import (
    AlgorithmName,
    AlgorithmStatus,
    AssuranceLevel,
    AttestationType,
    AuthMethod,
    AuthProfile,
    CallbackMechanism,
    ConformanceLevel,
    DegradationAction,
    AttestationDegradation,
    Environment,
    HashAlgorithm,
    HttpMethod,
    IdentityProof,
    NonceAlgorithm,
    ProofFormat,
    RechallengeTrigger,
    ReceiptSigning,
    RiskTier,
    SupportedFlow,
    TokenFormat,
    TrustTierAssurance,
    WebhookEvent,
)


# ---------------------------------------------------------------------------
# Helpers for building valid minimal objects
# ---------------------------------------------------------------------------

def _valid_algorithm_entry(**overrides) -> dict:
    data = {"algorithm": AlgorithmName.ED25519, "status": AlgorithmStatus.REQUIRED}
    data.update(overrides)
    return data


def _valid_canonicalization() -> CanonalizationProfile:
    return CanonalizationProfile(
        signature_algorithms=[
            AlgorithmEntry(**_valid_algorithm_entry())
        ]
    )


def _valid_axa_profile(**overrides) -> dict:
    data = {
        "supported_assurance_levels": [AssuranceLevel.A0, AssuranceLevel.A1],
        "minimum_assurance_level": AssuranceLevel.A0,
        "challenge_catalog_uri": "https://example.com/catalog",
        "canonicalization": _valid_canonicalization(),
    }
    data.update(overrides)
    return data


def _valid_handshake_profile(**overrides) -> dict:
    data = {
        "discovery_url": "https://example.com/.well-known/aas.json",
        "supported_flows": [SupportedFlow.AGENT_ASSERTION],
        "token_ttl_seconds": 900,
    }
    data.update(overrides)
    return data


def _valid_service_info(**overrides) -> dict:
    data = {
        "name": "test-service",
        "base_url": "https://example.com",
        "environment": Environment.LOCAL,
    }
    data.update(overrides)
    return data


def _valid_auth_config(**overrides) -> dict:
    data = {
        "profile": AuthProfile.OAUTH2_M2M,
        "methods": [AuthMethod.OAUTH2_CC],
    }
    data.update(overrides)
    return data


def _valid_operation(**overrides) -> dict:
    data = {
        "id": "tasks.read",
        "operation_version": "1.0.0",
        "description": "Read tasks",
        "path": "/v1/tasks",
        "method": HttpMethod.GET,
        "input_schema": "/schemas/v1/tasks-input.json",
        "output_schema": "/schemas/v1/tasks-output.json",
        "idempotent": True,
        "risk_tier": RiskTier.LOW,
        "requires_human_approval": False,
    }
    data.update(overrides)
    return data


def _valid_trust_tiers() -> dict:
    return {
        "unknown": {
            "max_risk_tier": "low",
            "max_requests_per_minute": 10,
            "required_assurance": "anonymous",
        },
        "verified": {
            "max_risk_tier": RiskTier.MEDIUM,
            "max_requests_per_minute": 100,
            "required_assurance": TrustTierAssurance.VERIFIED_IDENTITY,
        },
        "internal": {
            "max_risk_tier": RiskTier.HIGH,
            "max_requests_per_minute": 1000,
            "required_assurance": TrustTierAssurance.ENTERPRISE_ATTESTED,
        },
    }


def _valid_manifest_base(**overrides) -> dict:
    """Build the minimum valid core manifest payload."""
    data = {
        "standard": "AAS",
        "version": "0.6.0",
        "conformance_level": ConformanceLevel.CORE,
        "service": _valid_service_info(),
        "auth": _valid_auth_config(),
        "operations": [_valid_operation()],
        "handshake": _valid_handshake_profile(),
    }
    data.update(overrides)
    return data


def _valid_operational_manifest(**overrides) -> dict:
    data = _valid_manifest_base(
        conformance_level=ConformanceLevel.OPERATIONAL,
        trust_tiers=_valid_trust_tiers(),
        economic_controls={"budget": 100},
        slos={"availability": "99.9%"},
        axa_profile=_valid_axa_profile(),
        manifest_etag='W/"v1"',
    )
    data.update(overrides)
    return data


def _valid_governed_manifest(**overrides) -> dict:
    data = _valid_operational_manifest(
        conformance_level=ConformanceLevel.GOVERNED,
        portability_profile={"export_format": "json"},
        change_policy={
            "deprecation_window_days": 30,
            "compatibility_sla_days": 90,
            "breaking_change_freeze_days": 14,
        },
        compliance_profile={
            "data_residency_regions": ["us-east-1"],
            "retention_days": 365,
            "pii_handling": "minimized",
        },
        threat_model_uri="https://example.com/threat-model",
        threat_model_sha256="a" * 64,
        certification={"standard": "SOC2"},
    )
    data.update(overrides)
    return data


# ---------------------------------------------------------------------------
# Operation validators
# ---------------------------------------------------------------------------

class TestOperationValidators:
    def test_deprecated_without_sunset_at_raises(self):
        with pytest.raises(ValidationError, match="sunset_at is required"):
            Operation(**_valid_operation(deprecated=True, sunset_at=None))

    def test_deprecated_with_sunset_at_is_valid(self):
        op = Operation(**_valid_operation(deprecated=True, sunset_at="2026-12-31"))
        assert op.deprecated is True

    def test_high_risk_without_human_approval_raises(self):
        with pytest.raises(ValidationError, match="requires_human_approval must be true"):
            Operation(**_valid_operation(
                risk_tier=RiskTier.HIGH,
                requires_human_approval=False,
            ))

    def test_high_risk_with_human_approval_is_valid(self):
        op = Operation(**_valid_operation(
            risk_tier=RiskTier.HIGH,
            requires_human_approval=True,
        ))
        assert op.risk_tier == RiskTier.HIGH

    def test_low_risk_without_human_approval_is_valid(self):
        op = Operation(**_valid_operation(risk_tier=RiskTier.LOW, requires_human_approval=False))
        assert op.risk_tier == RiskTier.LOW


# ---------------------------------------------------------------------------
# AlgorithmEntry validators
# ---------------------------------------------------------------------------

class TestAlgorithmEntryValidators:
    def test_deprecated_status_without_date_raises(self):
        with pytest.raises(ValidationError, match="deprecated_after is required"):
            AlgorithmEntry(
                algorithm=AlgorithmName.ES256,
                status=AlgorithmStatus.DEPRECATED,
                deprecated_after=None,
            )

    def test_deprecated_status_with_date_is_valid(self):
        entry = AlgorithmEntry(
            algorithm=AlgorithmName.ES256,
            status=AlgorithmStatus.DEPRECATED,
            deprecated_after="2025-01-01",
        )
        assert entry.status == AlgorithmStatus.DEPRECATED

    def test_required_status_without_date_is_valid(self):
        entry = AlgorithmEntry(
            algorithm=AlgorithmName.ED25519,
            status=AlgorithmStatus.REQUIRED,
        )
        assert entry.deprecated_after is None


# ---------------------------------------------------------------------------
# AssuranceLevelRequirement validators
# ---------------------------------------------------------------------------

class TestAssuranceLevelRequirementValidators:
    def test_attestation_required_without_types_raises(self):
        with pytest.raises(ValidationError, match="attestation_types is required"):
            AssuranceLevelRequirement(
                identity_proof=IdentityProof.SIGNED_NONCE_AND_CHALLENGE_AND_ATTESTATION,
                challenge_required=True,
                behavioral_monitoring=True,
                attestation_required=True,
                attestation_types=None,
            )

    def test_attestation_required_with_types_is_valid(self):
        req = AssuranceLevelRequirement(
            identity_proof=IdentityProof.SIGNED_NONCE_AND_CHALLENGE_AND_ATTESTATION,
            challenge_required=True,
            behavioral_monitoring=True,
            attestation_required=True,
            attestation_types=[AttestationType.SPIFFE_SVID],
        )
        assert req.attestation_required is True

    def test_attestation_not_required_without_types_is_valid(self):
        req = AssuranceLevelRequirement(
            identity_proof=IdentityProof.SIGNED_NONCE,
            challenge_required=False,
            behavioral_monitoring=False,
            attestation_required=False,
        )
        assert req.attestation_types is None


# ---------------------------------------------------------------------------
# RechallengePolicy validators
# ---------------------------------------------------------------------------

class TestRechallengePolicyValidators:
    def test_periodic_trigger_without_interval_raises(self):
        with pytest.raises(ValidationError, match="periodic_interval_seconds is required"):
            RechallengePolicy(
                triggers=[RechallengeTrigger.PERIODIC],
                grace_window_ms=2000,
                periodic_interval_seconds=None,
            )

    def test_periodic_trigger_with_interval_is_valid(self):
        policy = RechallengePolicy(
            triggers=[RechallengeTrigger.PERIODIC],
            grace_window_ms=2000,
            periodic_interval_seconds=600,
        )
        assert policy.periodic_interval_seconds == 600

    def test_non_periodic_trigger_without_interval_is_valid(self):
        policy = RechallengePolicy(
            triggers=[RechallengeTrigger.CONFIDENCE_DROP],
            grace_window_ms=1000,
        )
        assert policy.periodic_interval_seconds is None


# ---------------------------------------------------------------------------
# DegradationPolicy validators
# ---------------------------------------------------------------------------

class TestDegradationPolicyValidators:
    def test_challenge_grace_period_without_seconds_raises(self):
        with pytest.raises(ValidationError, match="grace_period_seconds is required"):
            DegradationPolicy(
                on_challenge_infra_failure=DegradationAction.GRACE_PERIOD,
                on_attestation_infra_failure=AttestationDegradation.REJECT,
                grace_period_seconds=None,
            )

    def test_attestation_grace_period_without_seconds_raises(self):
        with pytest.raises(ValidationError, match="grace_period_seconds is required"):
            DegradationPolicy(
                on_challenge_infra_failure=DegradationAction.REJECT,
                on_attestation_infra_failure=AttestationDegradation.GRACE_PERIOD,
                grace_period_seconds=None,
            )

    def test_grace_period_with_seconds_is_valid(self):
        policy = DegradationPolicy(
            on_challenge_infra_failure=DegradationAction.GRACE_PERIOD,
            on_attestation_infra_failure=AttestationDegradation.REJECT,
            grace_period_seconds=300,
        )
        assert policy.grace_period_seconds == 300

    def test_no_grace_period_action_without_seconds_is_valid(self):
        policy = DegradationPolicy(
            on_challenge_infra_failure=DegradationAction.REJECT,
            on_attestation_infra_failure=AttestationDegradation.REJECT,
        )
        assert policy.grace_period_seconds is None


# ---------------------------------------------------------------------------
# AxaProfile validators
# ---------------------------------------------------------------------------

class TestAxaProfileValidators:
    def test_a0_absent_from_supported_levels_raises(self):
        with pytest.raises(ValidationError, match="A0 MUST always be in supported_assurance_levels"):
            AxaProfile(**_valid_axa_profile(
                supported_assurance_levels=[AssuranceLevel.A1, AssuranceLevel.A2]
            ))

    def test_a0_present_is_valid(self):
        profile = AxaProfile(**_valid_axa_profile(
            supported_assurance_levels=[AssuranceLevel.A0, AssuranceLevel.A1]
        ))
        assert AssuranceLevel.A0 in profile.supported_assurance_levels

    def test_only_a0_is_valid(self):
        profile = AxaProfile(**_valid_axa_profile(
            supported_assurance_levels=[AssuranceLevel.A0]
        ))
        assert profile.supported_assurance_levels == [AssuranceLevel.A0]


# ---------------------------------------------------------------------------
# DelegationTokenFlow validators
# ---------------------------------------------------------------------------

class TestDelegationTokenFlowValidators:
    def test_jwt_format_without_jwks_uri_raises(self):
        with pytest.raises(ValidationError, match="jwks_uri is required"):
            DelegationTokenFlow(
                token_endpoint="/v1/auth/delegate",
                token_format=TokenFormat.JWT,
                required_claims=["sub", "iss"],
                jwks_uri=None,
            )

    def test_jwt_format_with_jwks_uri_is_valid(self):
        flow = DelegationTokenFlow(
            token_endpoint="/v1/auth/delegate",
            token_format=TokenFormat.JWT,
            required_claims=["sub"],
            jwks_uri="https://example.com/.well-known/jwks.json",
        )
        assert flow.token_format == TokenFormat.JWT

    def test_opaque_format_without_jwks_uri_is_valid(self):
        flow = DelegationTokenFlow(
            token_endpoint="/v1/auth/delegate",
            token_format=TokenFormat.OPAQUE,
            required_claims=["sub"],
        )
        assert flow.jwks_uri is None


# ---------------------------------------------------------------------------
# StepUpApprovalFlow validators
# ---------------------------------------------------------------------------

class TestStepUpApprovalFlowValidators:
    def test_polling_mechanism_without_polling_endpoint_raises(self):
        with pytest.raises(ValidationError, match="polling_endpoint is required"):
            StepUpApprovalFlow(
                approval_endpoint="/v1/approvals",
                callback_mechanism=CallbackMechanism.POLLING,
                polling_endpoint=None,
            )

    def test_polling_mechanism_with_polling_endpoint_is_valid(self):
        flow = StepUpApprovalFlow(
            approval_endpoint="/v1/approvals",
            callback_mechanism=CallbackMechanism.POLLING,
            polling_endpoint="/v1/approvals/poll",
        )
        assert flow.callback_mechanism == CallbackMechanism.POLLING

    def test_webhook_mechanism_without_events_raises(self):
        with pytest.raises(ValidationError, match="webhook_events is required"):
            StepUpApprovalFlow(
                approval_endpoint="/v1/approvals",
                callback_mechanism=CallbackMechanism.WEBHOOK,
                webhook_events=None,
            )

    def test_webhook_mechanism_with_events_is_valid(self):
        flow = StepUpApprovalFlow(
            approval_endpoint="/v1/approvals",
            callback_mechanism=CallbackMechanism.WEBHOOK,
            webhook_events=[WebhookEvent.APPROVED, WebhookEvent.REJECTED],
        )
        assert WebhookEvent.APPROVED in flow.webhook_events


# ---------------------------------------------------------------------------
# Manifest conformance level validators
# ---------------------------------------------------------------------------

class TestManifestConformanceValidators:
    def test_core_manifest_valid_without_optional_fields(self):
        m = Manifest(**_valid_manifest_base())
        assert m.conformance_level == ConformanceLevel.CORE

    def test_operational_missing_trust_tiers_raises(self):
        data = _valid_operational_manifest()
        del data["trust_tiers"]
        with pytest.raises(ValidationError, match="trust_tiers"):
            Manifest(**data)

    def test_operational_missing_economic_controls_raises(self):
        data = _valid_operational_manifest()
        del data["economic_controls"]
        with pytest.raises(ValidationError, match="economic_controls"):
            Manifest(**data)

    def test_operational_missing_slos_raises(self):
        data = _valid_operational_manifest()
        del data["slos"]
        with pytest.raises(ValidationError, match="slos"):
            Manifest(**data)

    def test_operational_missing_axa_profile_raises(self):
        data = _valid_operational_manifest()
        del data["axa_profile"]
        with pytest.raises(ValidationError, match="axa_profile"):
            Manifest(**data)

    def test_operational_missing_manifest_etag_raises(self):
        data = _valid_operational_manifest()
        del data["manifest_etag"]
        with pytest.raises(ValidationError, match="manifest_etag"):
            Manifest(**data)

    def test_operational_with_all_required_fields_is_valid(self):
        m = Manifest(**_valid_operational_manifest())
        assert m.conformance_level == ConformanceLevel.OPERATIONAL

    def test_governed_missing_portability_profile_raises(self):
        data = _valid_governed_manifest()
        del data["portability_profile"]
        with pytest.raises(ValidationError, match="portability_profile"):
            Manifest(**data)

    def test_governed_missing_change_policy_raises(self):
        data = _valid_governed_manifest()
        del data["change_policy"]
        with pytest.raises(ValidationError, match="change_policy"):
            Manifest(**data)

    def test_governed_missing_compliance_profile_raises(self):
        data = _valid_governed_manifest()
        del data["compliance_profile"]
        with pytest.raises(ValidationError, match="compliance_profile"):
            Manifest(**data)

    def test_governed_missing_threat_model_uri_raises(self):
        data = _valid_governed_manifest()
        del data["threat_model_uri"]
        with pytest.raises(ValidationError, match="threat_model_uri"):
            Manifest(**data)

    def test_governed_missing_threat_model_sha256_raises(self):
        data = _valid_governed_manifest()
        del data["threat_model_sha256"]
        with pytest.raises(ValidationError, match="threat_model_sha256"):
            Manifest(**data)

    def test_governed_missing_certification_raises(self):
        data = _valid_governed_manifest()
        del data["certification"]
        with pytest.raises(ValidationError, match="certification"):
            Manifest(**data)

    def test_governed_with_all_required_fields_is_valid(self):
        m = Manifest(**_valid_governed_manifest())
        assert m.conformance_level == ConformanceLevel.GOVERNED

    def test_api_key_dev_in_staging_raises(self):
        data = _valid_manifest_base(
            auth=_valid_auth_config(
                profile=AuthProfile.API_KEY_DEV,
                methods=[AuthMethod.API_KEY],
            ),
            service=_valid_service_info(environment=Environment.STAGING),
        )
        with pytest.raises(ValidationError, match="api-key-dev-only.*local/dev"):
            Manifest(**data)

    def test_api_key_dev_in_prod_raises(self):
        data = _valid_manifest_base(
            auth=_valid_auth_config(
                profile=AuthProfile.API_KEY_DEV,
                methods=[AuthMethod.API_KEY],
            ),
            service=_valid_service_info(environment=Environment.PROD),
        )
        with pytest.raises(ValidationError, match="api-key-dev-only"):
            Manifest(**data)

    def test_api_key_dev_in_local_is_valid(self):
        data = _valid_manifest_base(
            auth=_valid_auth_config(
                profile=AuthProfile.API_KEY_DEV,
                methods=[AuthMethod.API_KEY],
            ),
            service=_valid_service_info(environment=Environment.LOCAL),
        )
        m = Manifest(**data)
        assert m.auth.profile == AuthProfile.API_KEY_DEV

    def test_api_key_dev_in_dev_is_valid(self):
        data = _valid_manifest_base(
            auth=_valid_auth_config(
                profile=AuthProfile.API_KEY_DEV,
                methods=[AuthMethod.API_KEY],
            ),
            service=_valid_service_info(environment=Environment.DEV),
        )
        m = Manifest(**data)
        assert m.service.environment == Environment.DEV
