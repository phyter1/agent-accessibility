from fastapi import APIRouter, Depends

from aas_ref.crypto.keys import jwks_document
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.deps import get_config

router = APIRouter(tags=["discovery"])


@router.get("/.well-known/aas.json")
async def get_manifest(config: ProviderConfig = Depends(get_config)) -> dict:
    """Return AAS manifest."""
    return {
        "standard": "AAS",
        "version": "0.6.0",
        "conformance_level": config.conformance_level,
        "manifest_ttl_seconds": 300,
        "manifest_etag": config.manifest_etag,
        "service": {
            "name": config.service_name,
            "base_url": config.base_url,
            "environment": config.environment,
        },
        "auth": {
            "profile": "oauth2-m2m-core",
            "methods": ["oauth2_client_credentials"],
            "scopes_supported": config.scopes_supported,
        },
        "handshake": {
            "discovery_url": f"{config.base_url}/.well-known/aas-handshake.json",
            "nonce_challenge_required": True,
            "supported_flows": ["agent_assertion", "delegation_token", "step_up_approval"],
            "token_ttl_seconds": config.token_ttl_seconds,
            "scope_binding_required": True,
            "risk_ceiling_binding_required": True,
            "revocation_endpoint": f"{config.base_url}/v1/auth/revoke",
            "receipt_signing": "hash_chain",
        },
        "operations": [
            {
                "id": "tasks.create",
                "operation_version": "1.0.0",
                "description": "Create a new task",
                "path": "/v1/tasks",
                "method": "POST",
                "input_schema": f"{config.base_url}/schemas/v1/create-task-request.json",
                "output_schema": f"{config.base_url}/schemas/v1/task-response.json",
                "idempotent": False,
                "risk_tier": "low",
                "requires_human_approval": False,
                "minimum_assurance_level": "A0",
            },
            {
                "id": "tasks.list",
                "operation_version": "1.0.0",
                "description": "List all tasks",
                "path": "/v1/tasks",
                "method": "GET",
                "input_schema": f"{config.base_url}/schemas/v1/empty.json",
                "output_schema": f"{config.base_url}/schemas/v1/task-list-response.json",
                "idempotent": True,
                "risk_tier": "low",
                "requires_human_approval": False,
                "minimum_assurance_level": "A0",
            },
            {
                "id": "accounts.delete",
                "operation_version": "1.0.0",
                "description": "Delete an account — high-risk, irreversible",
                "path": "/v1/accounts/{account_id}",
                "method": "DELETE",
                "input_schema": f"{config.base_url}/schemas/v1/delete-account-request.json",
                "output_schema": f"{config.base_url}/schemas/v1/empty.json",
                "idempotent": False,
                "risk_tier": "high",
                "requires_human_approval": True,
                "minimum_assurance_level": "A2",
            },
        ],
        "axa_profile": {
            "supported_assurance_levels": config.supported_assurance_levels,
            "minimum_assurance_level": config.minimum_assurance_level,
            "challenge_catalog_uri": f"{config.base_url}/.well-known/challenge-catalog.json",
            "challenge_catalog_version": "0.6.0",
            "canonicalization": {
                "json_canonicalization": "rfc8785",
                "signature_algorithms": [
                    {"algorithm": "ed25519", "status": "required"},
                ],
                "hash_algorithm": "sha-256",
                "proof_token_type": "axa+jwt",
            },
            "assurance_requirements": {
                "A0": {
                    "identity_proof": "signed_nonce",
                    "challenge_required": False,
                    "behavioral_monitoring": False,
                    "attestation_required": False,
                    "risk_ceiling": "low",
                },
                "A1": {
                    "identity_proof": "signed_nonce_and_challenge",
                    "challenge_required": True,
                    "behavioral_monitoring": False,
                    "attestation_required": False,
                    "required_challenge_types": ["compute_chain", "schema_transform"],
                    "risk_ceiling": "medium",
                },
                "A2": {
                    "identity_proof": "signed_nonce_and_challenge",
                    "challenge_required": True,
                    "behavioral_monitoring": True,
                    "attestation_required": False,
                    "required_challenge_types": [
                        "compute_chain",
                        "schema_transform",
                        "state_traversal",
                    ],
                    "risk_ceiling": "high",
                },
            },
            "behavioral_policy": {
                "scoring_dimensions": [
                    {
                        "dimension": "session_authenticity",
                        "range_min": 0.0,
                        "range_max": 1.0,
                        "description": "Is this the same entity?",
                    },
                    {
                        "dimension": "autonomous_operation",
                        "range_min": 0.0,
                        "range_max": 1.0,
                        "description": "Is it operating independently?",
                    },
                ],
                "confidence_thresholds": {
                    "high": {"min_score": 0.8, "action": "continue"},
                    "medium": {"min_score": 0.5, "action": "log_and_continue"},
                    "low": {"min_score": 0.3, "action": "rechallenge"},
                    "critical": {"min_score": 0.0, "action": "terminate_session"},
                },
                "micro_challenge_enabled": True,
            },
            "rechallenge_policy": {
                "triggers": ["confidence_drop", "risk_escalation"],
                "grace_window_ms": 5000,
            },
            "delegation_policy": {
                "max_delegation_depth": config.max_delegation_depth,
                "max_delegation_fan_out": config.max_delegation_fan_out,
                "callback_verification": "optional",
                "rechallenge_on_risk_escalation": True,
            },
            "degradation_policy": {
                "on_challenge_infra_failure": "degrade_to_A0",
                "on_attestation_infra_failure": "degrade_to_A2",
            },
        },
        "trust_tiers": {
            "unknown": {
                "max_risk_tier": "low",
                "max_requests_per_minute": 10,
                "required_assurance": "anonymous",
            },
            "verified": {
                "max_risk_tier": "medium",
                "max_requests_per_minute": 100,
                "required_assurance": "verified_identity",
            },
            "internal": {
                "max_risk_tier": "high",
                "max_requests_per_minute": 1000,
                "required_assurance": "enterprise_attested",
            },
        },
        "economic_controls": {
            "budget_enforcement": "soft",
            "rate_limiting": "token_bucket",
        },
        "slos": {
            "p99_latency_ms": 500,
            "availability_percent": 99.9,
        },
    }


@router.get("/.well-known/aas-handshake.json")
async def get_handshake_wire(config: ProviderConfig = Depends(get_config)) -> dict:
    """Return handshake wire protocol."""
    return {
        "protocol_version": "0.6",
        "flows": {
            "agent_assertion": {
                "nonce_endpoint": f"{config.base_url}/v1/auth/nonce",
                "nonce_algorithm": "ed25519",
                "proof_format": "jws-compact",
                "nonce_ttl_seconds": config.nonce_ttl_seconds,
                "manifest_etag_required": False,
            },
            "delegation_token": {
                "token_endpoint": f"{config.base_url}/v1/auth/delegate",
                "token_format": "jwt",
                "required_claims": [
                    "aas:delegator_sub",
                    "aas:root_sub",
                    "aas:delegation_depth",
                    "aas:delegated_scope",
                    "aas:delegated_risk_ceiling",
                    "aas:delegated_assurance",
                    "aas:delegation_path",
                ],
                "max_delegation_depth": config.max_delegation_depth,
                "max_delegation_fan_out": config.max_delegation_fan_out,
                "jwks_uri": f"{config.base_url}/.well-known/jwks.json",
            },
            "step_up_approval": {
                "approval_endpoint": f"{config.base_url}/v1/auth/approve",
                "callback_mechanism": "polling",
                "polling_endpoint": f"{config.base_url}/v1/auth/approve/poll",
                "approval_ttl_seconds": 300,
            },
            "revocation": {
                "revoke_endpoint": f"{config.base_url}/v1/auth/revoke",
                "request_body_field": "jti",
                "success_status": 204,
                "not_found_status": 404,
                "already_revoked_status": 409,
            },
            "axa_challenge": {
                "challenge_endpoint": f"{config.base_url}/v1/auth/challenge",
                "verify_endpoint": f"{config.base_url}/v1/auth/challenge/verify",
                "supported_challenge_types": [
                    "compute_chain",
                    "schema_transform",
                    "state_traversal",
                ],
                "challenge_ttl_seconds": config.challenge_ttl_seconds,
                "max_challenges_per_set": 3,
                "rechallenge_grace_window_ms": 5000,
                "micro_challenge": {
                    "enabled": True,
                    "trigger_risk_levels": ["high"],
                    "time_limit_ms": 2000,
                    "min_prove_items": 2,
                    "require_state_derivation": True,
                },
            },
        },
    }


@router.get("/.well-known/jwks.json")
async def get_jwks(config: ProviderConfig = Depends(get_config)) -> dict:
    """Return JWKS for token verification."""
    return jwks_document([config.public_key], kid_prefix="aas-ref")
