import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json({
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
  });
}
