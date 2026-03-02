import asyncio
import time
import uuid
from dataclasses import dataclass, field


@dataclass
class NonceRecord:
    nonce_id: str
    nonce: str
    agent_id: str
    requested_scopes: list[str]
    requested_risk_ceiling: str
    requested_assurance: str
    manifest_etag: str | None
    created_at: float
    expires_at: float
    used: bool = False


@dataclass
class SessionRecord:
    session_id: str  # = jti from token
    agent_id: str
    assurance_level: str
    scopes: list[str]
    risk_ceiling: str
    created_at: float
    expires_at: float
    nonce_id: str
    challenge_id: str | None = None
    transcript_digest: str | None = None
    behavioral_baseline_id: str | None = None
    operations: list[dict] = field(default_factory=list)  # history for micro-challenges
    revoked: bool = False


@dataclass
class ChallengeRecord:
    challenge_id: str
    nonce_id: str
    challenges: list[dict]  # list of challenge params
    binding_hash: str
    created_at: float
    expires_at: float
    verified: bool = False
    transcript_digest: str | None = None


class SessionStore:
    def __init__(self):
        self._lock = asyncio.Lock()
        self._nonces: dict[str, NonceRecord] = {}
        self._sessions: dict[str, SessionRecord] = {}
        self._challenges: dict[str, ChallengeRecord] = {}
        self._replay_cache: set[str] = set()  # jti values
        self._revoked: set[str] = set()  # jti values
        self._delegation_fan_out: dict[str, int] = {}  # root_sub -> count

    async def create_nonce(
        self,
        agent_id: str,
        requested_scopes: list[str],
        requested_risk_ceiling: str,
        requested_assurance: str,
        manifest_etag: str | None,
        ttl_seconds: int = 60,
    ) -> NonceRecord:
        """Create and store a new nonce."""
        now = time.time()
        record = NonceRecord(
            nonce_id=str(uuid.uuid4()),
            nonce=str(uuid.uuid4()),
            agent_id=agent_id,
            requested_scopes=requested_scopes,
            requested_risk_ceiling=requested_risk_ceiling,
            requested_assurance=requested_assurance,
            manifest_etag=manifest_etag,
            created_at=now,
            expires_at=now + ttl_seconds,
        )
        async with self._lock:
            self._nonces[record.nonce_id] = record
        return record

    async def get_nonce(self, nonce_id: str) -> NonceRecord | None:
        """Get nonce by ID. Returns None if not found or expired."""
        async with self._lock:
            record = self._nonces.get(nonce_id)
        if record is None:
            return None
        if time.time() > record.expires_at:
            return None
        return record

    async def mark_nonce_used(self, nonce_id: str) -> bool:
        """Mark nonce as used. Returns False if already used."""
        async with self._lock:
            record = self._nonces.get(nonce_id)
            if record is None or record.used:
                return False
            record.used = True
            return True

    async def create_challenge(
        self,
        nonce_id: str,
        challenges: list[dict],
        binding_hash: str,
        ttl_seconds: int = 60,
    ) -> ChallengeRecord:
        """Create and store a challenge set."""
        now = time.time()
        record = ChallengeRecord(
            challenge_id=str(uuid.uuid4()),
            nonce_id=nonce_id,
            challenges=challenges,
            binding_hash=binding_hash,
            created_at=now,
            expires_at=now + ttl_seconds,
        )
        async with self._lock:
            self._challenges[record.challenge_id] = record
        return record

    async def get_challenge(self, challenge_id: str) -> ChallengeRecord | None:
        """Get challenge by ID."""
        async with self._lock:
            record = self._challenges.get(challenge_id)
        if record is None:
            return None
        if time.time() > record.expires_at:
            return None
        return record

    async def mark_challenge_verified(self, challenge_id: str, transcript_digest: str):
        """Mark challenge as verified."""
        async with self._lock:
            record = self._challenges.get(challenge_id)
            if record is not None:
                record.verified = True
                record.transcript_digest = transcript_digest

    async def create_session(
        self,
        agent_id: str,
        assurance_level: str,
        scopes: list[str],
        risk_ceiling: str,
        nonce_id: str,
        challenge_id: str | None,
        transcript_digest: str | None,
        ttl_seconds: int,
        baseline_id: str | None = None,
        session_id: str | None = None,
    ) -> SessionRecord:
        """Create a session record."""
        now = time.time()
        record = SessionRecord(
            session_id=session_id or str(uuid.uuid4()),
            agent_id=agent_id,
            assurance_level=assurance_level,
            scopes=scopes,
            risk_ceiling=risk_ceiling,
            created_at=now,
            expires_at=now + ttl_seconds,
            nonce_id=nonce_id,
            challenge_id=challenge_id,
            transcript_digest=transcript_digest,
            behavioral_baseline_id=baseline_id,
        )
        async with self._lock:
            self._sessions[record.session_id] = record
        return record

    async def get_session(self, session_id: str) -> SessionRecord | None:
        """Get session by jti."""
        async with self._lock:
            record = self._sessions.get(session_id)
        if record is None:
            return None
        if record.revoked:
            return None
        if time.time() > record.expires_at:
            return None
        return record

    async def record_operation(self, session_id: str, operation: dict):
        """Record an operation in the session history (for micro-challenges)."""
        async with self._lock:
            record = self._sessions.get(session_id)
            if record is not None:
                record.operations.append(operation)

    async def revoke_session(self, jti: str) -> str:
        """Revoke a session. Returns 'revoked', 'already_revoked', or 'not_found'."""
        async with self._lock:
            if jti in self._revoked:
                return "already_revoked"
            record = self._sessions.get(jti)
            if record is None:
                return "not_found"
            record.revoked = True
            self._revoked.add(jti)
            return "revoked"

    async def is_revoked(self, jti: str) -> bool:
        """Check if a session is revoked."""
        async with self._lock:
            return jti in self._revoked

    async def check_replay(self, jti: str) -> bool:
        """Check if jti has been seen. Returns True if replay detected."""
        async with self._lock:
            return jti in self._replay_cache

    async def add_to_replay_cache(self, jti: str):
        """Add jti to replay cache."""
        async with self._lock:
            self._replay_cache.add(jti)

    async def get_delegation_fan_out(self, root_sub: str) -> int:
        """Get current fan-out count for a root agent."""
        async with self._lock:
            return self._delegation_fan_out.get(root_sub, 0)

    async def increment_delegation_fan_out(self, root_sub: str):
        """Increment fan-out counter."""
        async with self._lock:
            self._delegation_fan_out[root_sub] = (
                self._delegation_fan_out.get(root_sub, 0) + 1
            )

    async def decrement_delegation_fan_out(self, root_sub: str):
        """Decrement fan-out counter."""
        async with self._lock:
            current = self._delegation_fan_out.get(root_sub, 0)
            self._delegation_fan_out[root_sub] = max(0, current - 1)
