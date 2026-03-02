from pydantic import BaseModel, Field

from .enums import ErrorCode


class ProblemDetail(BaseModel):
    """RFC 7807 Problem Details with AAS extensions.

    Schema: aas-problem-v0.4.schema.json
    """
    type: str = Field(default="about:blank", description="URI reference identifying the problem type")
    title: str = Field(min_length=1)
    status: int = Field(ge=100, le=599)
    detail: str | None = None
    instance: str | None = None
    correlation_id: str = Field(min_length=8)
    retryable: bool
    error_code: ErrorCode
    retry_after_seconds: int | None = Field(default=None, ge=0)
