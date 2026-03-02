import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends

from aas_ref.models.enums import ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.models.tasks import CreateTaskRequest, TaskResponse
from aas_ref.provider.deps import require_auth

router = APIRouter(tags=["tasks"])

# In-memory task store for the reference implementation
_tasks: dict[str, dict] = {}


@router.post(
    "/v1/tasks",
    response_model=TaskResponse,
    responses={403: {"model": ProblemDetail}},
)
async def create_task(
    body: CreateTaskRequest,
    claims: dict = Depends(require_auth),
) -> TaskResponse:
    """Create a new task. Requires auth but no special assurance."""
    from aas_ref.provider.app import AASError

    # Verify 'tasks.write' scope
    scopes: list[str] = claims.get("aas:scopes", [])
    if "tasks.write" not in scopes:
        raise AASError(
            error_code=ErrorCode.AUTHORIZATION_DENIED,
            title="Insufficient scope",
            detail="Operation requires 'tasks.write' scope",
        )

    task_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    task = {
        "id": task_id,
        "title": body.title,
        "description": body.description,
        "status": "pending",
        "created_at": now,
    }
    _tasks[task_id] = task

    return TaskResponse(**task)


@router.get(
    "/v1/tasks",
    response_model=list[TaskResponse],
)
async def list_tasks(
    claims: dict = Depends(require_auth),
) -> list[TaskResponse]:
    """List all tasks. Low-risk read operation."""
    from aas_ref.provider.app import AASError

    scopes: list[str] = claims.get("aas:scopes", [])
    if "tasks.read" not in scopes:
        raise AASError(
            error_code=ErrorCode.AUTHORIZATION_DENIED,
            title="Insufficient scope",
            detail="Operation requires 'tasks.read' scope",
        )

    return [TaskResponse(**task) for task in _tasks.values()]
