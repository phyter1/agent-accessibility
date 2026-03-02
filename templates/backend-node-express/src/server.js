import express from "express";
import crypto from "node:crypto";

const app = express();
app.use(express.json());

const tasksByIdempotencyKey = new Map();

const manifest = {
  standard: "AAS",
  version: "0.4.0",
  conformance_level: "governed",
  manifest_ttl_seconds: 300,
  service: {
    name: "express-aas-starter",
    base_url: "http://localhost:3000",
    environment: "local",
    contact: "ops@example.com"
  },
  auth: {
    profile: "api-key-dev-only",
    methods: ["api_key"],
    scopes_supported: ["tasks.read", "tasks.write", "tasks.approve"]
  },
  handshake: {
    discovery_url: "http://localhost:3000/.well-known/aas-handshake.json",
    nonce_challenge_required: true,
    supported_flows: ["agent_assertion", "delegation_token", "step_up_approval"],
    token_ttl_seconds: 900,
    scope_binding_required: true,
    risk_ceiling_binding_required: true,
    revocation_endpoint: "http://localhost:3000/v1/auth/revoke",
    receipt_signing: "hash_chain"
  },
  operations: [
    {
      id: "tasks.create",
      operation_version: "1.0.0",
      description: "Create a task request",
      path: "/v1/tasks",
      method: "POST",
      input_schema: "https://example.com/schemas/v1/tasks.create.input.json",
      output_schema: "https://example.com/schemas/v1/tasks.create.output.json",
      idempotent: true,
      risk_tier: "low",
      requires_human_approval: false,
      supports_async: true
    },
    {
      id: "accounts.delete",
      operation_version: "1.0.0",
      description: "Delete an account",
      path: "/v1/accounts/{account_id}",
      method: "DELETE",
      input_schema: "https://example.com/schemas/v1/accounts.delete.input.json",
      output_schema: "https://example.com/schemas/v1/accounts.delete.output.json",
      idempotent: true,
      risk_tier: "high",
      requires_human_approval: true,
      supports_async: false
    }
  ],
  trust_tiers: {
    unknown: {
      max_risk_tier: "low",
      max_requests_per_minute: 30,
      required_assurance: "anonymous"
    },
    verified: {
      max_risk_tier: "medium",
      max_requests_per_minute: 120,
      required_assurance: "verified_identity"
    },
    internal: {
      max_risk_tier: "high",
      max_requests_per_minute: 600,
      required_assurance: "enterprise_attested"
    }
  },
  economic_controls: {
    max_request_tokens: 8192,
    max_response_tokens: 4096,
    max_latency_ms: 5000,
    fallback_policy: "summarize",
    max_cost_usd_per_1k_requests: 3.5
  },
  portability_profile: {
    profile_version: "1.0.0",
    minimum_interop_fields: ["id", "method", "path", "input_schema", "output_schema"],
    protocol_mappings: { openapi: true, mcp: true, a2a: true },
    fallback_behavior: "degrade",
    unsupported_features: []
  },
  slos: {
    success_rate_target: 0.995,
    p95_latency_ms: 1200,
    approval_wait_p95_seconds: 90,
    policy_false_positive_rate: 0.01,
    error_budget_percent: 0.5
  },
  change_policy: {
    deprecation_window_days: 120,
    compatibility_sla_days: 365,
    breaking_change_freeze_days: 30
  },
  compliance_profile: {
    data_residency_regions: ["us-east"],
    retention_days: 180,
    pii_handling: "minimized"
  },
  threat_model_uri: "https://example.com/security/aas-threat-model.json",
  threat_model_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  certification: {
    level: "self_attested",
    assessor: "Template Team",
    issued_at: "2026-03-01T00:00:00Z",
    expires_at: "2026-12-31T00:00:00Z",
    report_uri: "https://example.com/security/aas-self-attestation.pdf",
    evidence_artifacts: [
      {
        name: "conformance-log",
        sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        uri: "https://example.com/security/conformance-log.txt"
      }
    ]
  }
};

const handshakeWire = {
  protocol_version: "0.5",
  flows: {
    agent_assertion: {
      nonce_endpoint: "http://localhost:3000/v1/auth/nonce",
      nonce_algorithm: "ed25519",
      nonce_ttl_seconds: 60,
      proof_format: "jws-compact"
    },
    delegation_token: {
      token_endpoint: "http://localhost:3000/v1/auth/token",
      token_format: "jwt",
      required_claims: [
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "jti",
        "aas:scope",
        "aas:risk_ceiling",
        "aas:trust_tier",
        "aas:delegation_depth"
      ],
      max_delegation_depth: 2,
      jwks_uri: "http://localhost:3000/.well-known/jwks.json"
    },
    step_up_approval: {
      approval_endpoint: "http://localhost:3000/v1/auth/approve",
      callback_mechanism: "polling",
      polling_endpoint: "http://localhost:3000/v1/auth/approve/status",
      approval_ttl_seconds: 3600
    },
    revocation: {
      revoke_endpoint: "http://localhost:3000/v1/auth/revoke",
      request_body_field: "jti",
      success_status: 204,
      not_found_status: 404,
      already_revoked_status: 409
    }
  }
};

function problem(res, status, title, errorCode, detail, retryable = false) {
  return res
    .status(status)
    .type("application/problem+json")
    .json({
      type: `https://example.com/problems/${errorCode.toLowerCase()}`,
      title,
      status,
      detail,
      correlation_id: `req_${crypto.randomUUID().replaceAll("-", "").slice(0, 16)}`,
      retryable,
      error_code: errorCode
    });
}

app.get("/.well-known/aas.json", (_, res) => {
  res.json(manifest);
});

app.get("/.well-known/aas-handshake.json", (_, res) => {
  res.json(handshakeWire);
});

app.post("/v1/tasks", (req, res) => {
  const objective = req.body?.objective;
  if (typeof objective !== "string" || objective.trim().length === 0) {
    return problem(res, 400, "Bad Request", "INVALID_INPUT", "objective must be a non-empty string");
  }

  const key = req.get("Idempotency-Key");
  if (key && tasksByIdempotencyKey.has(key)) {
    return res.json(tasksByIdempotencyKey.get(key));
  }

  const payload = {
    task_id: `task_${crypto.randomUUID().replaceAll("-", "").slice(0, 10)}`,
    state: "submitted"
  };

  if (key) {
    tasksByIdempotencyKey.set(key, payload);
  }

  return res.json(payload);
});

app.get("/v1/tasks/:taskId", (req, res) => {
  res.json({ task_id: req.params.taskId, state: "working" });
});

app.delete("/v1/accounts/:accountId", (req, res) => {
  const token = req.get("X-Approval-Token");

  if (!token) {
    return problem(
      res,
      403,
      "Approval Required",
      "APPROVAL_REQUIRED",
      "High-risk operation requires a valid X-Approval-Token"
    );
  }

  if (token !== "approved-demo-token") {
    return problem(res, 403, "Forbidden", "INVALID_APPROVAL", "Approval token is invalid or expired");
  }

  return res.json({
    account_id: req.params.accountId,
    outcome: "deleted",
    decision: "approved"
  });
});

app.listen(3000, () => {
  console.log("AAS Express starter listening on :3000");
});
