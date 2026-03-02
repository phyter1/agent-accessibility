package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/gofiber/fiber/v2"
)

type problemPayload struct {
	Type          string `json:"type"`
	Title         string `json:"title"`
	Status        int    `json:"status"`
	Detail        string `json:"detail"`
	CorrelationID string `json:"correlation_id"`
	Retryable     bool   `json:"retryable"`
	ErrorCode     string `json:"error_code"`
}

var tasksByIdempotencyKey = map[string]fiber.Map{}

func newID(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s%s", prefix, hex.EncodeToString(b))
}

func problem(c *fiber.Ctx, status int, title, errorCode, detail string, retryable bool) error {
	payload := problemPayload{
		Type:          fmt.Sprintf("https://example.com/problems/%s", toLowerUnderscore(errorCode)),
		Title:         title,
		Status:        status,
		Detail:        detail,
		CorrelationID: newID("req_", 8),
		Retryable:     retryable,
		ErrorCode:     errorCode,
	}
	c.Set("Content-Type", "application/problem+json")
	return c.Status(status).JSON(payload)
}

func toLowerUnderscore(input string) string {
	out := make([]rune, 0, len(input))
	for _, r := range input {
		if r >= 'A' && r <= 'Z' {
			out = append(out, r+32)
		} else {
			out = append(out, r)
		}
	}
	return string(out)
}

func main() {
	app := fiber.New()

	manifest := fiber.Map{
		"standard":             "AAS",
		"version":              "0.4.0",
		"conformance_level":    "governed",
		"manifest_ttl_seconds": 300,
		"service": fiber.Map{
			"name":        "fiber-aas-starter",
			"base_url":    "http://localhost:8080",
			"environment": "local",
			"contact":     "ops@example.com",
		},
		"auth": fiber.Map{
			"profile":          "api-key-dev-only",
			"methods":          []string{"api_key"},
			"scopes_supported": []string{"tasks.read", "tasks.write", "tasks.approve"},
		},
		"handshake": fiber.Map{
			"discovery_url":                 "http://localhost:8080/.well-known/aas-handshake.json",
			"nonce_challenge_required":      true,
			"supported_flows":               []string{"agent_assertion", "delegation_token", "step_up_approval"},
			"token_ttl_seconds":             900,
			"scope_binding_required":        true,
			"risk_ceiling_binding_required": true,
			"revocation_endpoint":           "http://localhost:8080/v1/auth/revoke",
			"receipt_signing":               "hash_chain",
		},
		"operations": []fiber.Map{
			{
				"id":                      "tasks.create",
				"operation_version":       "1.0.0",
				"description":             "Create a task request",
				"path":                    "/v1/tasks",
				"method":                  "POST",
				"input_schema":            "https://example.com/schemas/v1/tasks.create.input.json",
				"output_schema":           "https://example.com/schemas/v1/tasks.create.output.json",
				"idempotent":              true,
				"risk_tier":               "low",
				"requires_human_approval": false,
				"supports_async":          true,
			},
			{
				"id":                      "accounts.delete",
				"operation_version":       "1.0.0",
				"description":             "Delete an account",
				"path":                    "/v1/accounts/{account_id}",
				"method":                  "DELETE",
				"input_schema":            "https://example.com/schemas/v1/accounts.delete.input.json",
				"output_schema":           "https://example.com/schemas/v1/accounts.delete.output.json",
				"idempotent":              true,
				"risk_tier":               "high",
				"requires_human_approval": true,
				"supports_async":          false,
			},
		},
		"trust_tiers": fiber.Map{
			"unknown": fiber.Map{
				"max_risk_tier":           "low",
				"max_requests_per_minute": 30,
				"required_assurance":      "anonymous",
			},
			"verified": fiber.Map{
				"max_risk_tier":           "medium",
				"max_requests_per_minute": 120,
				"required_assurance":      "verified_identity",
			},
			"internal": fiber.Map{
				"max_risk_tier":           "high",
				"max_requests_per_minute": 600,
				"required_assurance":      "enterprise_attested",
			},
		},
		"economic_controls": fiber.Map{
			"max_request_tokens":           8192,
			"max_response_tokens":          4096,
			"max_latency_ms":               5000,
			"fallback_policy":              "summarize",
			"max_cost_usd_per_1k_requests": 3.5,
		},
		"portability_profile": fiber.Map{
			"profile_version":        "1.0.0",
			"minimum_interop_fields": []string{"id", "method", "path", "input_schema", "output_schema"},
			"protocol_mappings":      fiber.Map{"openapi": true, "mcp": true, "a2a": true},
			"fallback_behavior":      "degrade",
			"unsupported_features":   []string{},
		},
		"slos": fiber.Map{
			"success_rate_target":        0.995,
			"p95_latency_ms":             1200,
			"approval_wait_p95_seconds":  90,
			"policy_false_positive_rate": 0.01,
			"error_budget_percent":       0.5,
		},
		"change_policy": fiber.Map{
			"deprecation_window_days":     120,
			"compatibility_sla_days":      365,
			"breaking_change_freeze_days": 30,
		},
		"compliance_profile": fiber.Map{
			"data_residency_regions": []string{"us-east"},
			"retention_days":         180,
			"pii_handling":           "minimized",
		},
		"threat_model_uri":    "https://example.com/security/aas-threat-model.json",
		"threat_model_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"certification": fiber.Map{
			"level":      "self_attested",
			"assessor":   "Template Team",
			"issued_at":  "2026-03-01T00:00:00Z",
			"expires_at": "2026-12-31T00:00:00Z",
			"report_uri": "https://example.com/security/aas-self-attestation.pdf",
			"evidence_artifacts": []fiber.Map{
				{
					"name":   "conformance-log",
					"sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
					"uri":    "https://example.com/security/conformance-log.txt",
				},
			},
		},
	}

	handshakeWire := fiber.Map{
		"protocol_version": "0.5",
		"flows": fiber.Map{
			"agent_assertion": fiber.Map{
				"nonce_endpoint":    "http://localhost:8080/v1/auth/nonce",
				"nonce_algorithm":   "ed25519",
				"nonce_ttl_seconds": 60,
				"proof_format":      "jws-compact",
			},
			"delegation_token": fiber.Map{
				"token_endpoint": "http://localhost:8080/v1/auth/token",
				"token_format":   "jwt",
				"required_claims": []string{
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
				},
				"max_delegation_depth": 2,
				"jwks_uri":             "http://localhost:8080/.well-known/jwks.json",
			},
			"step_up_approval": fiber.Map{
				"approval_endpoint":    "http://localhost:8080/v1/auth/approve",
				"callback_mechanism":   "polling",
				"polling_endpoint":     "http://localhost:8080/v1/auth/approve/status",
				"approval_ttl_seconds": 3600,
			},
			"revocation": fiber.Map{
				"revoke_endpoint":        "http://localhost:8080/v1/auth/revoke",
				"request_body_field":     "jti",
				"success_status":         204,
				"not_found_status":       404,
				"already_revoked_status": 409,
			},
		},
	}

	app.Get("/.well-known/aas.json", func(c *fiber.Ctx) error {
		return c.JSON(manifest)
	})
	app.Get("/.well-known/aas-handshake.json", func(c *fiber.Ctx) error {
		return c.JSON(handshakeWire)
	})

	app.Post("/v1/tasks", func(c *fiber.Ctx) error {
		var in struct {
			Objective string `json:"objective"`
		}
		if err := c.BodyParser(&in); err != nil || len(in.Objective) == 0 {
			return problem(c, fiber.StatusBadRequest, "Bad Request", "INVALID_INPUT", "objective must be a non-empty string", false)
		}

		if key := c.Get("Idempotency-Key"); key != "" {
			if existing, ok := tasksByIdempotencyKey[key]; ok {
				return c.JSON(existing)
			}
			out := fiber.Map{"task_id": newID("task_", 5), "state": "submitted"}
			tasksByIdempotencyKey[key] = out
			return c.JSON(out)
		}

		return c.JSON(fiber.Map{"task_id": newID("task_", 5), "state": "submitted"})
	})

	app.Get("/v1/tasks/:taskId", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"task_id": c.Params("taskId"), "state": "working"})
	})

	app.Delete("/v1/accounts/:accountId", func(c *fiber.Ctx) error {
		token := c.Get("X-Approval-Token")
		if token == "" {
			return problem(c, fiber.StatusForbidden, "Approval Required", "APPROVAL_REQUIRED", "High-risk operation requires a valid X-Approval-Token", false)
		}
		if token != "approved-demo-token" {
			return problem(c, fiber.StatusForbidden, "Forbidden", "INVALID_APPROVAL", "Approval token is invalid or expired", false)
		}

		return c.JSON(fiber.Map{"account_id": c.Params("accountId"), "outcome": "deleted", "decision": "approved"})
	})

	_ = app.Listen(":8080")
}
