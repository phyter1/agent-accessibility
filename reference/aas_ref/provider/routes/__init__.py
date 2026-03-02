from .accounts import router as accounts_router
from .challenge import router as challenge_router
from .delegate import router as delegate_router
from .discovery import router as discovery_router
from .nonce import router as nonce_router
from .revoke import router as revoke_router
from .tasks import router as tasks_router
from .token import router as token_router
from .verify import router as verify_router

__all__ = [
    "accounts_router",
    "challenge_router",
    "delegate_router",
    "discovery_router",
    "nonce_router",
    "revoke_router",
    "tasks_router",
    "token_router",
    "verify_router",
]
