import { NextRequest, NextResponse } from "next/server";
import { randomUUID } from "node:crypto";

const byIdempotency = new Map<string, { task_id: string; state: string }>();

function problem(status: number, title: string, errorCode: string, detail: string, retryable = false) {
  return NextResponse.json(
    {
      type: `https://example.com/problems/${errorCode.toLowerCase()}`,
      title,
      status,
      detail,
      correlation_id: `req_${randomUUID().replaceAll("-", "").slice(0, 16)}`,
      retryable,
      error_code: errorCode
    },
    { status, headers: { "content-type": "application/problem+json" } }
  );
}

export async function POST(req: NextRequest) {
  const body = await req.json().catch(() => null);
  const objective = body?.objective;

  if (typeof objective !== "string" || objective.trim().length === 0) {
    return problem(400, "Bad Request", "INVALID_INPUT", "objective must be a non-empty string");
  }

  const key = req.headers.get("idempotency-key");
  if (key && byIdempotency.has(key)) {
    return NextResponse.json(byIdempotency.get(key));
  }

  const payload = {
    task_id: `task_${randomUUID().replaceAll("-", "").slice(0, 10)}`,
    state: "submitted"
  };

  if (key) {
    byIdempotency.set(key, payload);
  }

  return NextResponse.json(payload);
}
