import React, { useEffect, useState } from "react";
import { SafeAreaView, ScrollView, Text } from "react-native";

type AASManifest = {
  standard: "AAS";
  version: string;
  conformance_level: "core" | "operational" | "governed";
  handshake: {
    discovery_url: string;
    nonce_challenge_required: boolean;
    token_ttl_seconds: number;
  };
  trust_tiers: {
    unknown: { max_risk_tier: "low" | "medium"; max_requests_per_minute: number };
    verified: { max_risk_tier: "low" | "medium" | "high"; max_requests_per_minute: number };
    internal: { max_risk_tier: "low" | "medium" | "high"; max_requests_per_minute: number };
  };
  economic_controls: {
    max_request_tokens: number;
    max_response_tokens: number;
    max_latency_ms: number;
    fallback_policy: "reject" | "summarize" | "batch" | "cached";
  };
  operations: Array<{
    id: string;
    path: string;
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
    risk_tier: "low" | "medium" | "high";
    requires_human_approval: boolean;
  }>;
};

type AASHandshakeWire = {
  protocol_version: string;
  flows: {
    delegation_token?: {
      token_format: "jwt" | "opaque";
      required_claims: string[];
    };
    step_up_approval?: {
      callback_mechanism: "polling" | "webhook";
      approval_ttl_seconds: number;
    };
    revocation?: {
      request_body_field: "jti";
      success_status: 204;
    };
  };
};

type ProblemDetails = {
  type: string;
  title: string;
  status: number;
  detail?: string;
  correlation_id: string;
  retryable: boolean;
  error_code?: string;
};

const BASE_URL = "http://localhost:3000";

async function fetchManifest(): Promise<AASManifest> {
  const res = await fetch(`${BASE_URL}/.well-known/aas.json`);
  if (!res.ok) {
    throw new Error(`Manifest fetch failed: ${res.status}`);
  }
  return (await res.json()) as AASManifest;
}

async function fetchHandshakeWire(discoveryUrl: string): Promise<AASHandshakeWire> {
  const res = await fetch(discoveryUrl);
  if (!res.ok) {
    throw new Error(`Handshake discovery fetch failed: ${res.status}`);
  }
  return (await res.json()) as AASHandshakeWire;
}

async function createTask(objective: string) {
  const res = await fetch(`${BASE_URL}/api/v1/tasks`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "idempotency-key": "mobile-demo-key-1"
    },
    body: JSON.stringify({ objective })
  });

  if (!res.ok) {
    const problem = (await res.json()) as ProblemDetails;
    return { ok: false, problem };
  }

  return { ok: true, payload: await res.json() };
}

async function deleteAccount(accountId: string, approvalToken?: string) {
  const res = await fetch(`${BASE_URL}/api/v1/accounts/${accountId}`, {
    method: "DELETE",
    headers: approvalToken ? { "x-approval-token": approvalToken } : {}
  });

  if (!res.ok) {
    const problem = (await res.json()) as ProblemDetails;
    return { ok: false, problem };
  }

  return { ok: true, payload: await res.json() };
}

export default function App() {
  const [logLines, setLogLines] = useState<string[]>(["booting..."]);

  useEffect(() => {
    async function run() {
      try {
        const manifest = await fetchManifest();
        const handshakeWire = await fetchHandshakeWire(manifest.handshake.discovery_url);
        setLogLines((prev) => [
          ...prev,
          `manifest loaded: ${manifest.standard} ${manifest.version} (${manifest.conformance_level})`,
          `budget: req<=${manifest.economic_controls.max_request_tokens}, resp<=${manifest.economic_controls.max_response_tokens}`,
          `handshake: nonce=${manifest.handshake.nonce_challenge_required}, ttl=${manifest.handshake.token_ttl_seconds}s`,
          `wire: protocol=${handshakeWire.protocol_version}, token=${handshakeWire.flows.delegation_token?.token_format ?? "n/a"}`,
          `step-up: ${handshakeWire.flows.step_up_approval?.callback_mechanism ?? "n/a"}, ttl=${handshakeWire.flows.step_up_approval?.approval_ttl_seconds ?? 0}s`,
          `revocation: field=${handshakeWire.flows.revocation?.request_body_field ?? "n/a"}, success=${handshakeWire.flows.revocation?.success_status ?? 0}`
        ]);

        const lowRisk = await createTask("Generate nightly audit report");
        if (!lowRisk.ok) {
          setLogLines((prev) => [...prev, `task failed: ${lowRisk.problem.error_code}`]);
        } else {
          setLogLines((prev) => [...prev, `task created: ${lowRisk.payload.task_id}`]);
        }

        const highRiskDenied = await deleteAccount("acct_123");
        if (!highRiskDenied.ok) {
          setLogLines((prev) => [
            ...prev,
            `high-risk blocked: ${highRiskDenied.problem.error_code} (${highRiskDenied.problem.correlation_id})`
          ]);
        }

        const highRiskApproved = await deleteAccount("acct_123", "approved-demo-token");
        if (highRiskApproved.ok) {
          setLogLines((prev) => [...prev, `high-risk approved: ${highRiskApproved.payload.outcome}`]);
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : "unknown error";
        setLogLines((prev) => [...prev, `fatal: ${message}`]);
      }
    }

    run();
  }, []);

  return (
    <SafeAreaView>
      <ScrollView contentInsetAdjustmentBehavior="automatic" style={{ padding: 16 }}>
        <Text style={{ fontSize: 22, fontWeight: "700", marginBottom: 8 }}>AAS Mobile Starter</Text>
        {logLines.map((line, idx) => (
          <Text key={`${idx}-${line}`} style={{ marginBottom: 4, fontFamily: "Courier" }}>
            {line}
          </Text>
        ))}
      </ScrollView>
    </SafeAreaView>
  );
}
