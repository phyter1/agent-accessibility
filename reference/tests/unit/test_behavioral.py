import pytest

from aas_ref.provider.session.behavioral import BehavioralScorer


class TestBehavioralScorer:
    def setup_method(self):
        self.scorer = BehavioralScorer()

    def test_initial_confidence_is_1_0_for_both_dimensions(self):
        baseline = self.scorer.create_baseline("session-1")
        assert baseline.session_authenticity == 1.0
        assert baseline.autonomous_operation == 1.0

    def test_get_confidence_returns_full_scores_for_new_session(self):
        self.scorer.create_baseline("session-1")
        confidence = self.scorer.get_confidence("session-1")
        assert confidence["session_authenticity"] == 1.0
        assert confidence["autonomous_operation"] == 1.0
        assert confidence["threshold_action"] == "continue"

    def test_get_confidence_no_baseline_returns_defaults(self):
        # No baseline created — should return 1.0 defaults
        confidence = self.scorer.get_confidence("nonexistent-session")
        assert confidence["session_authenticity"] == 1.0
        assert confidence["autonomous_operation"] == 1.0
        assert confidence["threshold_action"] == "continue"

    def test_recording_normal_requests_maintains_high_confidence(self):
        self.scorer.create_baseline("session-2")
        # Send several evenly-spaced requests
        import time
        for _ in range(5):
            self.scorer.record_request(
                "session-2",
                {"is_correction": False, "is_error": False},
            )
            time.sleep(0.01)

        confidence = self.scorer.get_confidence("session-2")
        # Confidence should remain high with consistent timing
        assert confidence["session_authenticity"] >= 0.8
        assert confidence["autonomous_operation"] >= 0.8
        assert confidence["threshold_action"] == "continue"

    def test_inject_timing_anomaly_degrades_session_authenticity(self):
        self.scorer.create_baseline("session-3")
        self.scorer.inject_anomaly("session-3", "session_authenticity", 0.4)
        confidence = self.scorer.get_confidence("session-3")
        assert confidence["session_authenticity"] == pytest.approx(0.6, abs=1e-6)

    def test_inject_autonomous_op_anomaly_degrades_autonomous_operation(self):
        self.scorer.create_baseline("session-4")
        self.scorer.inject_anomaly("session-4", "autonomous_operation", 0.6)
        confidence = self.scorer.get_confidence("session-4")
        assert confidence["autonomous_operation"] == pytest.approx(0.4, abs=1e-6)

    def test_threshold_action_log_and_continue_at_medium_score(self):
        self.scorer.create_baseline("session-5")
        # Bring both dimensions into medium range (0.5–0.8)
        self.scorer.inject_anomaly("session-5", "session_authenticity", 0.3)
        self.scorer.inject_anomaly("session-5", "autonomous_operation", 0.3)
        confidence = self.scorer.get_confidence("session-5")
        assert confidence["threshold_action"] == "log_and_continue"

    def test_threshold_action_rechallenge_at_low_score(self):
        self.scorer.create_baseline("session-6")
        self.scorer.inject_anomaly("session-6", "session_authenticity", 0.6)
        self.scorer.inject_anomaly("session-6", "autonomous_operation", 0.6)
        confidence = self.scorer.get_confidence("session-6")
        assert confidence["threshold_action"] == "rechallenge"

    def test_threshold_action_terminate_session_at_critical_score(self):
        self.scorer.create_baseline("session-7")
        self.scorer.inject_anomaly("session-7", "session_authenticity", 0.9)
        self.scorer.inject_anomaly("session-7", "autonomous_operation", 0.9)
        confidence = self.scorer.get_confidence("session-7")
        assert confidence["threshold_action"] == "terminate_session"

    def test_threshold_determined_by_minimum_dimension(self):
        self.scorer.create_baseline("session-8")
        # session_authenticity stays high, autonomous_operation is degraded
        self.scorer.inject_anomaly("session-8", "autonomous_operation", 0.6)
        confidence = self.scorer.get_confidence("session-8")
        # min(1.0, 0.4) = 0.4 → low → rechallenge
        assert confidence["threshold_action"] == "rechallenge"

    def test_multiple_sessions_tracked_independently(self):
        self.scorer.create_baseline("alpha")
        self.scorer.create_baseline("beta")

        # Degrade alpha only
        self.scorer.inject_anomaly("alpha", "session_authenticity", 0.8)

        alpha_conf = self.scorer.get_confidence("alpha")
        beta_conf = self.scorer.get_confidence("beta")

        assert alpha_conf["session_authenticity"] < 0.5
        assert beta_conf["session_authenticity"] == 1.0

    def test_error_requests_degrade_autonomous_operation(self):
        self.scorer.create_baseline("session-9")
        for _ in range(5):
            self.scorer.record_request("session-9", {"is_correction": False, "is_error": True})

        confidence = self.scorer.get_confidence("session-9")
        assert confidence["autonomous_operation"] < 1.0

    def test_correction_requests_degrade_session_authenticity(self):
        self.scorer.create_baseline("session-10")
        # Record many correction requests to saturate correction density
        for _ in range(10):
            self.scorer.record_request("session-10", {"is_correction": True, "is_error": False})

        confidence = self.scorer.get_confidence("session-10")
        assert confidence["session_authenticity"] < 1.0

    def test_scores_clamped_at_zero_on_excessive_injection(self):
        self.scorer.create_baseline("session-11")
        self.scorer.inject_anomaly("session-11", "session_authenticity", 5.0)
        self.scorer.inject_anomaly("session-11", "autonomous_operation", 5.0)
        confidence = self.scorer.get_confidence("session-11")
        assert confidence["session_authenticity"] == 0.0
        assert confidence["autonomous_operation"] == 0.0

    def test_scores_clamped_at_one_on_negative_injection(self):
        self.scorer.create_baseline("session-12")
        # Inject negative amount — score should not exceed 1.0
        self.scorer.inject_anomaly("session-12", "session_authenticity", -0.5)
        confidence = self.scorer.get_confidence("session-12")
        assert confidence["session_authenticity"] == 1.0
