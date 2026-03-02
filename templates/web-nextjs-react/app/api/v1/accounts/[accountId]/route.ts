import { NextRequest, NextResponse } from "next/server";
import { randomUUID } from "node:crypto";

function problem(status: number, title: string, errorCode: string, detail: string) {
  return NextResponse.json(
    {
      type: `https://example.com/problems/${errorCode.toLowerCase()}`,
      title,
      status,
      detail,
      correlation_id: `req_${randomUUID().replaceAll("-", "").slice(0, 16)}`,
      retryable: false,
      error_code: errorCode
    },
    { status, headers: { "content-type": "application/problem+json" } }
  );
}

export async function DELETE(req: NextRequest, { params }: { params: { accountId: string } }) {
  const token = req.headers.get("x-approval-token");
  if (!token) {
    return problem(
      403,
      "Approval Required",
      "APPROVAL_REQUIRED",
      "High-risk operation requires a valid X-Approval-Token"
    );
  }

  if (token !== "approved-demo-token") {
    return problem(403, "Forbidden", "INVALID_APPROVAL", "Approval token is invalid or expired");
  }

  return NextResponse.json({ account_id: params.accountId, outcome: "deleted", decision: "approved" });
}
