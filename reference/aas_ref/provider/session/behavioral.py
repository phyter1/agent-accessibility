import time
import uuid
from dataclasses import dataclass, field


@dataclass
class BehavioralBaseline:
    baseline_id: str
    session_id: str
    created_at: float
    avg_request_interval_ms: float = 0.0
    request_count: int = 0
    last_request_at: float = 0.0
    timing_samples: list[float] = field(default_factory=list)
    correction_count: int = 0
    error_count: int = 0

    # Current confidence scores
    session_authenticity: float = 1.0
    autonomous_operation: float = 1.0


class BehavioralScorer:
    """
    2D behavioral confidence scorer.

    Dimensions:
    - session_authenticity: Is this the same entity? (timing coherence, correction density)
    - autonomous_operation: Is it operating independently? (intent coherence, tool use, error recovery)

    Thresholds map to actions:
    - high (>= 0.8): continue
    - medium (>= 0.5): log_and_continue
    - low (>= 0.3): rechallenge
    - critical (< 0.3): terminate_session
    """

    # How many standard deviations a timing sample must deviate to penalize
    _TIMING_ANOMALY_THRESHOLD_STDEV = 2.0
    # Penalty per anomalous timing sample
    _TIMING_ANOMALY_PENALTY = 0.05
    # Penalty per correction event relative to request count
    _CORRECTION_DENSITY_PENALTY = 0.1
    # Ratio of corrections to requests that triggers max penalty
    _CORRECTION_DENSITY_SATURATION = 0.3
    # Penalty per error event on autonomous_operation
    _ERROR_PENALTY = 0.05
    # Error count that saturates the autonomous_operation penalty
    _ERROR_SATURATION = 5

    def __init__(self, thresholds: dict | None = None):
        self._thresholds = thresholds or {
            "high": {"min_score": 0.8, "action": "continue"},
            "medium": {"min_score": 0.5, "action": "log_and_continue"},
            "low": {"min_score": 0.3, "action": "rechallenge"},
            "critical": {"min_score": 0.0, "action": "terminate_session"},
        }
        self._baselines: dict[str, BehavioralBaseline] = {}

    def create_baseline(self, session_id: str) -> BehavioralBaseline:
        """Create initial behavioral baseline for a session."""
        baseline = BehavioralBaseline(
            baseline_id=str(uuid.uuid4()),
            session_id=session_id,
            created_at=time.time(),
        )
        self._baselines[session_id] = baseline
        return baseline

    def record_request(self, session_id: str, request_info: dict) -> None:
        """Record a request for behavioral analysis."""
        baseline = self._baselines.get(session_id)
        if baseline is None:
            return

        now = time.time()

        # Track inter-request timing
        if baseline.last_request_at > 0:
            interval_ms = (now - baseline.last_request_at) * 1000
            baseline.timing_samples.append(interval_ms)

            # Update rolling average
            n = len(baseline.timing_samples)
            baseline.avg_request_interval_ms = (
                baseline.avg_request_interval_ms * (n - 1) + interval_ms
            ) / n

        baseline.last_request_at = now
        baseline.request_count += 1

        # Track corrections (rapid sequential requests to same endpoint)
        if request_info.get("is_correction"):
            baseline.correction_count += 1

        # Track errors
        if request_info.get("is_error"):
            baseline.error_count += 1

        # Recompute scores
        baseline.session_authenticity = self._compute_session_authenticity(baseline)
        baseline.autonomous_operation = self._compute_autonomous_operation(baseline)

    def get_confidence(self, session_id: str) -> dict:
        """
        Get current confidence scores.

        Returns: {
            "session_authenticity": float,
            "autonomous_operation": float,
            "threshold_action": str (continue/log_and_continue/rechallenge/degrade_assurance/terminate_session)
        }
        """
        baseline = self._baselines.get(session_id)
        if baseline is None:
            # No baseline yet — default to full confidence
            return {
                "session_authenticity": 1.0,
                "autonomous_operation": 1.0,
                "threshold_action": "continue",
            }

        session_auth = baseline.session_authenticity
        autonomous_op = baseline.autonomous_operation
        action = self._determine_action(session_auth, autonomous_op)

        return {
            "session_authenticity": session_auth,
            "autonomous_operation": autonomous_op,
            "threshold_action": action,
        }

    def _compute_session_authenticity(self, baseline: BehavioralBaseline) -> float:
        """Compute session authenticity based on timing coherence and correction density."""
        score = 1.0

        # Timing coherence: penalise anomalous inter-request intervals
        if len(baseline.timing_samples) >= 3:
            mean = baseline.avg_request_interval_ms
            variance = sum(
                (s - mean) ** 2 for s in baseline.timing_samples
            ) / len(baseline.timing_samples)
            stdev = variance ** 0.5

            if stdev > 0:
                anomaly_count = sum(
                    1
                    for s in baseline.timing_samples
                    if abs(s - mean) > self._TIMING_ANOMALY_THRESHOLD_STDEV * stdev
                )
                score -= anomaly_count * self._TIMING_ANOMALY_PENALTY

        # Correction density: ratio of corrections to requests
        if baseline.request_count > 0:
            correction_ratio = baseline.correction_count / baseline.request_count
            # Scale penalty: full penalty at saturation ratio
            density_factor = min(
                correction_ratio / self._CORRECTION_DENSITY_SATURATION, 1.0
            )
            score -= density_factor * self._CORRECTION_DENSITY_PENALTY

        return max(0.0, min(1.0, score))

    def _compute_autonomous_operation(self, baseline: BehavioralBaseline) -> float:
        """Compute autonomous operation confidence based on intent coherence and error recovery."""
        score = 1.0

        # Erratic error recovery: penalise high error counts
        if baseline.error_count > 0:
            error_factor = min(baseline.error_count / self._ERROR_SATURATION, 1.0)
            score -= error_factor * (self._ERROR_PENALTY * self._ERROR_SATURATION)

        return max(0.0, min(1.0, score))

    def _determine_action(self, session_auth: float, autonomous_op: float) -> str:
        """Determine threshold action based on minimum of both dimensions."""
        combined = min(session_auth, autonomous_op)

        # Sort thresholds descending by min_score to find highest matching bracket
        sorted_thresholds = sorted(
            self._thresholds.items(),
            key=lambda item: item[1]["min_score"],
            reverse=True,
        )
        for _name, config in sorted_thresholds:
            if combined >= config["min_score"]:
                return config["action"]

        # Fallback — should be unreachable if "critical" threshold has min_score=0.0
        return "terminate_session"

    def inject_anomaly(self, session_id: str, dimension: str, amount: float) -> None:
        """For testing: inject an anomaly to lower confidence."""
        baseline = self._baselines.get(session_id)
        if baseline is None:
            return

        if dimension == "session_authenticity":
            baseline.session_authenticity = max(
                0.0, min(1.0, baseline.session_authenticity - amount)
            )
        elif dimension == "autonomous_operation":
            baseline.autonomous_operation = max(
                0.0, min(1.0, baseline.autonomous_operation - amount)
            )
