from typing import Optional
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI(title="AAS FastAPI Starter")

TASKS: dict[str, dict] = {}

MANIFEST = {
    "standard": "AAS",
    "version": "0.4.0",
    "conformance_level": "governed",
    "manifest_ttl_seconds": 300,
    "service": {
        "name": "fastapi-aas-starter",
        "base_url": "http://localhost:8000",
        "environment": "local",
        "contact": "ops@example.com",
    },
    "auth": {
        "profile": "api-key-dev-only",
        "methods": ["api_key"],
        "scopes_supported": ["tasks.read", "tasks.write", "tasks.approve"],
    },
    "handshake": {
        "discovery_url": "http://localhost:8000/.well-known/aas-handshake.json",
        "nonce_challenge_required": True,
        "supported_flows": ["agent_assertion", "delegation_token", "step_up_approval"],
        "token_ttl_seconds": 900,
        "scope_binding_required": True,
        "risk_ceiling_binding_required": True,
        "revocation_endpoint": "http://localhost:8000/v1/auth/revoke",
        "receipt_signing": "hash_chain",
    },
    "operations": [
        {
            "id": "tasks.create",
            "operation_version": "1.0.0",
            "description": "Create a task request",
            "path": "/v1/tasks",
            "method": "POST",
            "input_schema": "https://example.com/schemas/v1/tasks.create.input.json",
            "output_schema": "https://example.com/schemas/v1/tasks.create.output.json",
            "idempotent": True,
            "risk_tier": "low",
            "requires_human_approval": False,
            "supports_async": True,
        },
        {
            "id": "accounts.delete",
            "operation_version": "1.0.0",
            "description": "Delete an account",
            "path": "/v1/accounts/{account_id}",
            "method": "DELETE",
            "input_schema": "https://example.com/schemas/v1/accounts.delete.input.json",
            "output_schema": "https://example.com/schemas/v1/accounts.delete.output.json",
            "idempotent": True,
            "risk_tier": "high",
            "requires_human_approval": True,
            "supports_async": False,
        },
    ],
    "trust_tiers": {
        "unknown": {
            "max_risk_tier": "low",
            "max_requests_per_minute": 30,
            "required_assurance": "anonymous",
        },
        "verified": {
            "max_risk_tier": "medium",
            "max_requests_per_minute": 120,
            "required_assurance": "verified_identity",
        },
        "internal": {
            "max_risk_tier": "high",
            "max_requests_per_minute": 600,
            "required_assurance": "enterprise_attested",
        },
    },
    "economic_controls": {
        "max_request_tokens": 8192,
        "max_response_tokens": 4096,
        "max_latency_ms": 5000,
        "fallback_policy": "summarize",
        "max_cost_usd_per_1k_requests": 3.5,
    },
    "portability_profile": {
        "profile_version": "1.0.0",
        "minimum_interop_fields": ["id", "method", "path", "input_schema", "output_schema"],
        "protocol_mappings": {"openapi": True, "mcp": True, "a2a": True},
        "fallback_behavior": "degrade",
        "unsupported_features": [],
    },
    "slos": {
        "success_rate_target": 0.995,
        "p95_latency_ms": 1200,
        "approval_wait_p95_seconds": 90,
        "policy_false_positive_rate": 0.01,
        "error_budget_percent": 0.5,
    },
    "change_policy": {
        "deprecation_window_days": 120,
        "compatibility_sla_days": 365,
        "breaking_change_freeze_days": 30,
    },
    "compliance_profile": {
        "data_residency_regions": ["us-east"],
        "retention_days": 180,
        "pii_handling": "minimized",
    },
    "threat_model_uri": "https://example.com/security/aas-threat-model.json",
    "threat_model_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "certification": {
        "level": "self_attested",
        "assessor": "Template Team",
        "issued_at": "2026-03-01T00:00:00Z",
        "expires_at": "2026-12-31T00:00:00Z",
        "report_uri": "https://example.com/security/aas-self-attestation.pdf",
        "evidence_artifacts": [
            {
                "name": "conformance-log",
                "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "uri": "https://example.com/security/conformance-log.txt",
            }
        ],
    },
}

HANDSHAKE_WIRE = {
    "protocol_version": "0.5",
    "flows": {
        "agent_assertion": {
            "nonce_endpoint": "http://localhost:8000/v1/auth/nonce",
            "nonce_algorithm": "ed25519",
            "nonce_ttl_seconds": 60,
            "proof_format": "jws-compact",
        },
        "delegation_token": {
            "token_endpoint": "http://localhost:8000/v1/auth/token",
            "token_format": "jwt",
            "required_claims": [
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "jti",
                "aas:scope",
                "aas:risk_ceiling",
                "aas:trust_tier",
                "aas:delegation_depth",
            ],
            "max_delegation_depth": 2,
            "jwks_uri": "http://localhost:8000/.well-known/jwks.json",
        },
        "step_up_approval": {
            "approval_endpoint": "http://localhost:8000/v1/auth/approve",
            "callback_mechanism": "polling",
            "polling_endpoint": "http://localhost:8000/v1/auth/approve/status",
            "approval_ttl_seconds": 3600,
        },
        "revocation": {
            "revoke_endpoint": "http://localhost:8000/v1/auth/revoke",
            "request_body_field": "jti",
            "success_status": 204,
            "not_found_status": 404,
            "already_revoked_status": 409,
        },
    },
}


class CreateTaskInput(BaseModel):
    objective: str


class CreateTaskOutput(BaseModel):
    task_id: str
    state: str


def problem(status: int, title: str, error_code: str, detail: str, retryable: bool = False) -> JSONResponse:
    correlation_id = f"req_{uuid4().hex[:16]}"
    payload = {
        "type": f"https://example.com/problems/{error_code.lower()}",
        "title": title,
        "status": status,
        "detail": detail,
        "correlation_id": correlation_id,
        "retryable": retryable,
        "error_code": error_code,
    }
    return JSONResponse(content=payload, status_code=status, media_type="application/problem+json")


@app.get("/.well-known/aas.json")
def get_manifest() -> dict:
    return MANIFEST


@app.get("/.well-known/aas-handshake.json")
def get_handshake_wire() -> dict:
    return HANDSHAKE_WIRE


@app.post("/v1/tasks", response_model=CreateTaskOutput)
def create_task(payload: CreateTaskInput, idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key")):
    if not payload.objective.strip():
        return problem(400, "Bad Request", "INVALID_INPUT", "objective must be a non-empty string")

    if idempotency_key and idempotency_key in TASKS:
        existing = TASKS[idempotency_key]
        return CreateTaskOutput(task_id=existing["task_id"], state=existing["state"])

    task_id = f"task_{uuid4().hex[:10]}"
    result = {"task_id": task_id, "state": "submitted"}
    if idempotency_key:
        TASKS[idempotency_key] = result
    return CreateTaskOutput(**result)


@app.get("/v1/tasks/{task_id}")
def get_task(task_id: str) -> dict:
    return {"task_id": task_id, "state": "working"}


@app.delete("/v1/accounts/{account_id}")
def delete_account(account_id: str, approval_token: Optional[str] = Header(default=None, alias="X-Approval-Token")):
    if not approval_token:
        return problem(
            403,
            "Approval Required",
            "APPROVAL_REQUIRED",
            "High-risk operation requires a valid X-Approval-Token",
        )

    if approval_token != "approved-demo-token":
        return problem(403, "Forbidden", "INVALID_APPROVAL", "Approval token is invalid or expired")

    return {"account_id": account_id, "outcome": "deleted", "decision": "approved"}


@app.exception_handler(HTTPException)
def handle_http_exception(_, exc: HTTPException):
    return problem(exc.status_code, "HTTP Error", "HTTP_ERROR", str(exc.detail))
