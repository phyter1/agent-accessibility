import json
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from aas_ref.models.enums import ERROR_CODE_STATUS, ErrorCode
from aas_ref.models.problem import ProblemDetail
from aas_ref.provider.audit.chain import AuditChain
from aas_ref.provider.config import ProviderConfig
from aas_ref.provider.routes import (
    accounts_router,
    challenge_router,
    delegate_router,
    discovery_router,
    nonce_router,
    revoke_router,
    tasks_router,
    token_router,
    verify_router,
)
from aas_ref.provider.session.behavioral import BehavioralScorer
from aas_ref.provider.session.micro_challenge import MicroChallengeManager
from aas_ref.provider.session.store import SessionStore


class AASError(Exception):
    """Base exception for AAS errors. Renders as application/problem+json."""

    def __init__(
        self,
        error_code: ErrorCode,
        title: str,
        detail: str | None = None,
        status: int | None = None,
        instance: str | None = None,
        retryable: bool = False,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(title)
        self.error_code = error_code
        self.title = title
        self.detail = detail
        self.status = status if status is not None else ERROR_CODE_STATUS.get(error_code, 500)
        self.instance = instance
        self.retryable = retryable
        self.retry_after_seconds = retry_after_seconds
        self.correlation_id = str(uuid.uuid4())


def _make_lifespan(config: ProviderConfig | None):
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.config = config or ProviderConfig()
        app.state.store = SessionStore()
        app.state.audit = AuditChain()
        app.state.scorer = BehavioralScorer()
        app.state.micro = MicroChallengeManager()
        yield

    return lifespan


def create_app(config: ProviderConfig | None = None) -> FastAPI:
    app = FastAPI(
        title="AAS v0.6 Reference Provider",
        lifespan=_make_lifespan(config),
    )

    app.include_router(discovery_router)
    app.include_router(nonce_router)
    app.include_router(challenge_router)
    app.include_router(verify_router)
    app.include_router(token_router)
    app.include_router(delegate_router)
    app.include_router(revoke_router)
    app.include_router(tasks_router)
    app.include_router(accounts_router)

    @app.exception_handler(AASError)
    async def aas_error_handler(request: Request, exc: AASError):
        problem = ProblemDetail(
            type=f"https://aas.example.com/errors/{exc.error_code}",
            title=exc.title,
            status=exc.status,
            detail=exc.detail,
            instance=exc.instance,
            correlation_id=exc.correlation_id,
            retryable=exc.retryable,
            error_code=exc.error_code,
            retry_after_seconds=exc.retry_after_seconds,
        )
        return JSONResponse(
            status_code=exc.status,
            content=problem.model_dump(exclude_none=False),
            media_type="application/problem+json",
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        """Catch-all for Pydantic validation errors.

        Prevents upstream FastAPI/Starlette crashes when error details contain
        non-serialisable values (Infinity, NaN, raw bytes). We sanitise the
        error list to plain JSON-safe types before serialisation.
        """
        safe_errors = []
        for err in exc.errors():
            safe_err = {}
            for k, v in err.items():
                try:
                    json.dumps(v, allow_nan=False)
                    safe_err[k] = v
                except (TypeError, ValueError):
                    safe_err[k] = repr(v)
            safe_errors.append(safe_err)

        return JSONResponse(
            status_code=422,
            content={
                "type": "https://aas.example.com/errors/SCHEMA_VALIDATION_FAILED",
                "title": "Validation error",
                "status": 422,
                "detail": "Request body failed schema validation",
                "errors": safe_errors,
                "correlation_id": str(uuid.uuid4()),
                "retryable": False,
                "error_code": "SCHEMA_VALIDATION_FAILED",
            },
            media_type="application/problem+json",
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception):
        """Last-resort catch-all so no request ever produces an unhandled 500."""
        return JSONResponse(
            status_code=500,
            content={
                "type": "https://aas.example.com/errors/INTERNAL_ERROR",
                "title": "Internal server error",
                "status": 500,
                "detail": None,
                "correlation_id": str(uuid.uuid4()),
                "retryable": True,
                "error_code": "INTERNAL_ERROR",
            },
            media_type="application/problem+json",
        )

    return app


def run():
    import uvicorn

    uvicorn.run("aas_ref.provider.app:create_app", factory=True, host="0.0.0.0", port=8000)
