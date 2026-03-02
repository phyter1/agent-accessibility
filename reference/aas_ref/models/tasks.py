from pydantic import BaseModel, Field


class CreateTaskRequest(BaseModel):
    """Request body for creating a new task."""
    title: str = Field(min_length=1, max_length=200)
    description: str | None = None


class TaskResponse(BaseModel):
    """Response body for a task resource."""
    id: str
    title: str
    description: str | None = None
    status: str = "pending"
    created_at: str


class DeleteAccountRequest(BaseModel):
    """Request body for account deletion — requires explicit confirmation string."""
    confirmation: str = Field(
        pattern=r"^DELETE-[A-Z0-9]+$",
        description="Must match 'DELETE-<ACCOUNT_ID>' to confirm deletion",
    )
