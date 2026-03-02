from enum import StrEnum


class AssuranceLevel(StrEnum):
    A0 = "A0"
    A1 = "A1"
    A2 = "A2"
    A3 = "A3"
    A3_PARTIAL = "A3_partial"


class DelegatedAssuranceLevel(StrEnum):
    A0_DELEGATED = "A0_delegated"
    A1_DELEGATED = "A1_delegated"
    A2_DELEGATED = "A2_delegated"
    A3_DELEGATED = "A3_delegated"


class AnyAssuranceLevel(StrEnum):
    """Union of direct and delegated levels."""
    A0 = "A0"
    A1 = "A1"
    A2 = "A2"
    A3 = "A3"
    A3_PARTIAL = "A3_partial"
    A0_DELEGATED = "A0_delegated"
    A1_DELEGATED = "A1_delegated"
    A2_DELEGATED = "A2_delegated"
    A3_DELEGATED = "A3_delegated"


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ConformanceLevel(StrEnum):
    CORE = "core"
    OPERATIONAL = "operational"
    GOVERNED = "governed"


class Environment(StrEnum):
    LOCAL = "local"
    DEV = "dev"
    STAGING = "staging"
    PROD = "prod"


class AuthProfile(StrEnum):
    API_KEY_DEV = "api-key-dev-only"
    OAUTH2_M2M = "oauth2-m2m-core"
    MTLS = "mtls-core"


class AuthMethod(StrEnum):
    API_KEY = "api_key"
    OAUTH2_CC = "oauth2_client_credentials"
    MTLS = "mtls"


class HttpMethod(StrEnum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class ErrorCode(StrEnum):
    INVALID_INPUT = "INVALID_INPUT"
    SCHEMA_VALIDATION_FAILED = "SCHEMA_VALIDATION_FAILED"
    AUTHENTICATION_FAILED = "AUTHENTICATION_FAILED"
    AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    INVALID_APPROVAL = "INVALID_APPROVAL"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    TRUST_TIER_DENIED = "TRUST_TIER_DENIED"
    THREAT_MODEL_BLOCKED = "THREAT_MODEL_BLOCKED"
    PRECONDITION_FAILED = "PRECONDITION_FAILED"
    IDEMPOTENCY_CONFLICT = "IDEMPOTENCY_CONFLICT"
    RATE_LIMITED = "RATE_LIMITED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    RESOURCE_NOT_FOUND = "RESOURCE_NOT_FOUND"
    CONFLICT = "CONFLICT"
    UPSTREAM_UNAVAILABLE = "UPSTREAM_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"
    RECHALLENGE_REQUIRED = "RECHALLENGE_REQUIRED"
    ASSURANCE_INSUFFICIENT = "ASSURANCE_INSUFFICIENT"
    MANIFEST_STALE = "MANIFEST_STALE"
    DELEGATION_DEPTH_EXCEEDED = "DELEGATION_DEPTH_EXCEEDED"
    DELEGATION_FAN_OUT_EXCEEDED = "DELEGATION_FAN_OUT_EXCEEDED"
    DELEGATION_SCOPE_VIOLATION = "DELEGATION_SCOPE_VIOLATION"
    DELEGATION_VERIFICATION_FAILED = "DELEGATION_VERIFICATION_FAILED"
    CHALLENGE_EXPIRED = "CHALLENGE_EXPIRED"
    CHALLENGE_BINDING_MISMATCH = "CHALLENGE_BINDING_MISMATCH"


# Map error codes to HTTP status codes
ERROR_CODE_STATUS: dict[ErrorCode, int] = {
    ErrorCode.INVALID_INPUT: 400,
    ErrorCode.SCHEMA_VALIDATION_FAILED: 422,
    ErrorCode.AUTHENTICATION_FAILED: 401,
    ErrorCode.AUTHORIZATION_DENIED: 403,
    ErrorCode.APPROVAL_REQUIRED: 403,
    ErrorCode.INVALID_APPROVAL: 403,
    ErrorCode.POLICY_VIOLATION: 403,
    ErrorCode.TRUST_TIER_DENIED: 403,
    ErrorCode.THREAT_MODEL_BLOCKED: 403,
    ErrorCode.PRECONDITION_FAILED: 412,
    ErrorCode.IDEMPOTENCY_CONFLICT: 409,
    ErrorCode.RATE_LIMITED: 429,
    ErrorCode.BUDGET_EXCEEDED: 429,
    ErrorCode.RESOURCE_NOT_FOUND: 404,
    ErrorCode.CONFLICT: 409,
    ErrorCode.UPSTREAM_UNAVAILABLE: 502,
    ErrorCode.INTERNAL_ERROR: 500,
    ErrorCode.RECHALLENGE_REQUIRED: 403,
    ErrorCode.ASSURANCE_INSUFFICIENT: 403,
    ErrorCode.MANIFEST_STALE: 409,
    ErrorCode.DELEGATION_DEPTH_EXCEEDED: 403,
    ErrorCode.DELEGATION_FAN_OUT_EXCEEDED: 403,
    ErrorCode.DELEGATION_SCOPE_VIOLATION: 403,
    ErrorCode.DELEGATION_VERIFICATION_FAILED: 403,
    ErrorCode.CHALLENGE_EXPIRED: 410,
    ErrorCode.CHALLENGE_BINDING_MISMATCH: 400,
}


class IdentityProof(StrEnum):
    SIGNED_NONCE = "signed_nonce"
    SIGNED_NONCE_AND_CHALLENGE = "signed_nonce_and_challenge"
    SIGNED_NONCE_AND_CHALLENGE_AND_ATTESTATION = "signed_nonce_and_challenge_and_attestation"


class ThresholdAction(StrEnum):
    CONTINUE = "continue"
    LOG_AND_CONTINUE = "log_and_continue"
    RECHALLENGE = "rechallenge"
    DEGRADE_ASSURANCE = "degrade_assurance"
    TERMINATE_SESSION = "terminate_session"


class ScoringDimensionName(StrEnum):
    SESSION_AUTHENTICITY = "session_authenticity"
    AUTONOMOUS_OPERATION = "autonomous_operation"


class BehavioralSignalCategory(StrEnum):
    TIMING_COHERENCE = "timing_coherence"
    CORRECTION_DENSITY = "correction_density"
    INTENT_COHERENCE = "intent_coherence"
    TOOL_USE_NATURALNESS = "tool_use_naturalness"
    ERROR_RECOVERY = "error_recovery"


class RechallengeTrigger(StrEnum):
    CONFIDENCE_DROP = "confidence_drop"
    RISK_ESCALATION = "risk_escalation"
    TOKEN_REFRESH = "token_refresh"
    PERIODIC = "periodic"


class CallbackVerification(StrEnum):
    NONE = "none"
    OPTIONAL = "optional"
    REQUIRED = "required"


class DegradationAction(StrEnum):
    REJECT = "reject"
    DEGRADE_TO_A0 = "degrade_to_A0"
    DEGRADE_TO_A1 = "degrade_to_A1"
    GRACE_PERIOD = "grace_period"


class AttestationDegradation(StrEnum):
    REJECT = "reject"
    DEGRADE_TO_A2 = "degrade_to_A2"
    GRACE_PERIOD = "grace_period"


class AlgorithmName(StrEnum):
    ED25519 = "ed25519"
    ES256 = "es256"
    RS256 = "rs256"


class AlgorithmStatus(StrEnum):
    REQUIRED = "required"
    RECOMMENDED = "recommended"
    DEPRECATED = "deprecated"
    PROHIBITED = "prohibited"


class ChallengeLifecycle(StrEnum):
    EXPERIMENTAL = "experimental"
    STABLE = "stable"
    DEPRECATED = "deprecated"
    REMOVED = "removed"


class NodeType(StrEnum):
    TRANSFORM = "transform"
    VALIDATE = "validate"
    BRANCH = "branch"
    MERGE = "merge"
    TERMINAL = "terminal"


class FaultType(StrEnum):
    STATE_CORRUPTION = "state_corruption"
    EDGE_REMOVAL = "edge_removal"
    INVARIANT_VIOLATION = "invariant_violation"
    TIMEOUT_INJECTION = "timeout_injection"
    PHANTOM_EDGE = "phantom_edge"


class ActorType(StrEnum):
    AGENT = "agent"
    SERVICE = "service"
    HUMAN = "human"
    DELEGATED_AGENT = "delegated_agent"


class EventType(StrEnum):
    OPERATION_PROPOSED = "operation_proposed"
    OPERATION_APPROVED = "operation_approved"
    OPERATION_REJECTED = "operation_rejected"
    OPERATION_BLOCKED = "operation_blocked"
    OPERATION_EXECUTED = "operation_executed"
    OPERATION_ROLLED_BACK = "operation_rolled_back"
    AXA_CHALLENGE_ISSUED = "axa_challenge_issued"
    AXA_CHALLENGE_PASSED = "axa_challenge_passed"
    AXA_CHALLENGE_FAILED = "axa_challenge_failed"
    AXA_RECHALLENGE_TRIGGERED = "axa_rechallenge_triggered"
    AXA_RECHALLENGE_PASSED = "axa_rechallenge_passed"
    AXA_RECHALLENGE_FAILED = "axa_rechallenge_failed"
    AXA_CONFIDENCE_DEGRADED = "axa_confidence_degraded"
    AXA_CONFIDENCE_RESTORED = "axa_confidence_restored"
    AXA_SESSION_TERMINATED = "axa_session_terminated"
    AXA_ATTESTATION_VERIFIED = "axa_attestation_verified"
    AXA_ATTESTATION_REJECTED = "axa_attestation_rejected"
    AXA_DELEGATION_CREATED = "axa_delegation_created"
    AXA_DELEGATION_CALLBACK_VERIFIED = "axa_delegation_callback_verified"
    AXA_DELEGATION_CALLBACK_DENIED = "axa_delegation_callback_denied"
    AXA_DELEGATION_REVOKED = "axa_delegation_revoked"
    AXA_MICRO_CHALLENGE_ISSUED = "axa_micro_challenge_issued"
    AXA_MICRO_CHALLENGE_PASSED = "axa_micro_challenge_passed"
    AXA_MICRO_CHALLENGE_FAILED = "axa_micro_challenge_failed"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    PENDING = "pending"


class Decision(StrEnum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    BLOCKED = "blocked"
    EXECUTED = "executed"
    ROLLED_BACK = "rolled_back"


class IntentSourceType(StrEnum):
    AUTONOMOUS = "autonomous"
    DELEGATED = "delegated"
    HUMAN_DIRECTED = "human_directed"


class IntentOrigin(StrEnum):
    INTERNAL_POLICY = "internal_policy"
    TASK_QUEUE = "task_queue"
    OPERATOR_DIRECTIVE = "operator_directive"


class CallbackResult(StrEnum):
    VERIFIED = "verified"
    DENIED = "denied"
    TIMEOUT = "timeout"
    SKIPPED = "skipped"


class NonceAlgorithm(StrEnum):
    ED25519 = "ed25519"
    ES256 = "es256"


class ProofFormat(StrEnum):
    JWS_COMPACT = "jws-compact"
    RAW_SIGNATURE = "raw-signature"


class TokenFormat(StrEnum):
    JWT = "jwt"
    OPAQUE = "opaque"


class CallbackMechanism(StrEnum):
    POLLING = "polling"
    WEBHOOK = "webhook"


class AttestationType(StrEnum):
    TEE_INTEL_TDX = "tee_intel_tdx"
    TEE_NVIDIA_CC = "tee_nvidia_cc"
    SPIFFE_SVID = "spiffe_svid"
    TPM_ATTESTATION = "tpm_attestation"


class ReceiptSigning(StrEnum):
    NONE = "none"
    HASH_CHAIN = "hash_chain"
    JWS = "jws"


class TrustTierAssurance(StrEnum):
    ANONYMOUS = "anonymous"
    VERIFIED_IDENTITY = "verified_identity"
    ENTERPRISE_ATTESTED = "enterprise_attested"


class SupportedFlow(StrEnum):
    AGENT_ASSERTION = "agent_assertion"
    DELEGATION_TOKEN = "delegation_token"
    STEP_UP_APPROVAL = "step_up_approval"


class WebhookEvent(StrEnum):
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class HashAlgorithm(StrEnum):
    SHA_256 = "sha-256"
    SHA_384 = "sha-384"


class MinimumAssuranceForChallenge(StrEnum):
    A1 = "A1"
    A2 = "A2"
    A3 = "A3"


class DifficultyParameterType(StrEnum):
    INTEGER = "integer"
    NUMBER = "number"


class PiiHandling(StrEnum):
    NONE = "none"
    MINIMIZED = "minimized"
    FULL = "full"
