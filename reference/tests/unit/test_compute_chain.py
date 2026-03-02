"""Unit tests for compute_chain challenge."""
import pytest

from aas_ref.provider.challenges.compute_chain import (
    ComputeChainGenerator,
    ComputeChainVerifier,
    _compute_chain,
)
from aas_ref.agent.solvers.compute_chain import solve as agent_solve


class TestComputeChainGenerator:
    def setup_method(self):
        self.gen = ComputeChainGenerator()

    def test_generate_returns_required_fields(self):
        params = self.gen.generate()
        assert "seed" in params
        assert "chain_length" in params
        assert "hmac_interval" in params
        assert "hmac_key" in params

    def test_seed_is_hex_string(self):
        params = self.gen.generate()
        # Should be parseable as hex
        bytes.fromhex(params["seed"])

    def test_hmac_key_is_hex_string(self):
        params = self.gen.generate()
        bytes.fromhex(params["hmac_key"])

    def test_chain_length_in_bounds(self):
        params = self.gen.generate()
        assert 1000 <= params["chain_length"] <= 50000

    def test_hmac_interval_in_bounds(self):
        params = self.gen.generate()
        assert 50 <= params["hmac_interval"] <= 500

    def test_difficulty_chain_length_respected(self):
        params = self.gen.generate(difficulty={"chain_length": 2000})
        assert params["chain_length"] == 2000

    def test_difficulty_hmac_interval_respected(self):
        params = self.gen.generate(difficulty={"hmac_interval": 200})
        assert params["hmac_interval"] == 200

    def test_different_difficulties_produce_different_lengths(self):
        params_a = self.gen.generate(difficulty={"chain_length": 1000})
        params_b = self.gen.generate(difficulty={"chain_length": 10000})
        assert params_a["chain_length"] != params_b["chain_length"]

    def test_chain_length_clamped_at_minimum(self):
        params = self.gen.generate(difficulty={"chain_length": 1})
        assert params["chain_length"] == 1000

    def test_chain_length_clamped_at_maximum(self):
        params = self.gen.generate(difficulty={"chain_length": 999999})
        assert params["chain_length"] == 50000


class TestComputeChainVerifier:
    def setup_method(self):
        self.gen = ComputeChainGenerator()
        self.verifier = ComputeChainVerifier()

    def test_solve_returns_hex_result(self):
        params = self.gen.generate(difficulty={"chain_length": 1000})
        solution = self.verifier.solve(params)
        assert "result" in solution
        # Should be a valid hex string
        bytes.fromhex(solution["result"])

    def test_verify_correct_solution_passes(self):
        params = self.gen.generate(difficulty={"chain_length": 1000})
        solution = self.verifier.solve(params)
        assert self.verifier.verify(params, solution) is True

    def test_verify_wrong_result_fails(self):
        params = self.gen.generate(difficulty={"chain_length": 1000})
        assert self.verifier.verify(params, {"result": "deadbeef" * 8}) is False

    def test_verify_empty_response_fails(self):
        params = self.gen.generate(difficulty={"chain_length": 1000})
        assert self.verifier.verify(params, {}) is False

    def test_solver_and_agent_agree(self):
        params = self.gen.generate(difficulty={"chain_length": 1000})
        verifier_solution = self.verifier.solve(params)
        agent_solution = agent_solve(params)
        assert verifier_solution["result"] == agent_solution["result"]

    def test_verifier_accepts_agent_solution(self):
        params = self.gen.generate(difficulty={"chain_length": 1000})
        agent_solution = agent_solve(params)
        assert self.verifier.verify(params, agent_solution) is True

    def test_different_seeds_produce_different_results(self):
        import secrets
        params_a = {
            "seed": secrets.token_hex(32),
            "chain_length": 1000,
            "hmac_interval": 100,
            "hmac_key": secrets.token_hex(32),
        }
        params_b = {
            "seed": secrets.token_hex(32),
            "chain_length": 1000,
            "hmac_interval": 100,
            "hmac_key": secrets.token_hex(32),
        }
        result_a = _compute_chain(**params_a)
        result_b = _compute_chain(**params_b)
        # Astronomically unlikely to collide
        assert result_a != result_b

    def test_determinism_same_params(self):
        import secrets
        seed = secrets.token_hex(32)
        hmac_key = secrets.token_hex(32)
        result1 = _compute_chain(seed=seed, chain_length=500, hmac_interval=50, hmac_key=hmac_key)
        result2 = _compute_chain(seed=seed, chain_length=500, hmac_interval=50, hmac_key=hmac_key)
        assert result1 == result2

    def test_hmac_interval_affects_result(self):
        import secrets
        seed = secrets.token_hex(32)
        hmac_key = secrets.token_hex(32)
        result_a = _compute_chain(seed=seed, chain_length=200, hmac_interval=50, hmac_key=hmac_key)
        result_b = _compute_chain(seed=seed, chain_length=200, hmac_interval=100, hmac_key=hmac_key)
        assert result_a != result_b
