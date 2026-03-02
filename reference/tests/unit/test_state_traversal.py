"""Unit tests for state_traversal challenge."""
import pytest

from aas_ref.provider.challenges.state_traversal import (
    StateTraversalGenerator,
    StateTraversalVerifier,
    solve_dag,
    _generate_dag,
    _inject_faults,
)
from aas_ref.agent.solvers.state_traversal import solve as agent_solve


def is_dag(nodes: list[dict], edges: list[dict], entry_id: str) -> bool:
    """Verify no cycles using DFS."""
    node_ids = {n["id"] for n in nodes}
    adjacency: dict[str, list[str]] = {n["id"]: [] for n in nodes}
    for edge in edges:
        src = edge.get("from_", edge.get("from"))
        adjacency[src].append(edge["to"])

    WHITE, GRAY, BLACK = 0, 1, 2
    color = {n: WHITE for n in node_ids}

    def dfs(node: str) -> bool:
        color[node] = GRAY
        for nxt in adjacency[node]:
            if color[nxt] == GRAY:
                return False  # cycle found
            if color[nxt] == WHITE and not dfs(nxt):
                return False
        color[node] = BLACK
        return True

    for node in node_ids:
        if color[node] == WHITE:
            if not dfs(node):
                return False
    return True


def has_path(edges: list[dict], entry_id: str, exit_id: str) -> bool:
    """BFS to check reachability."""
    from collections import deque
    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        src = edge.get("from_", edge.get("from"))
        adjacency.setdefault(src, []).append(edge["to"])

    visited = {entry_id}
    queue = deque([entry_id])
    while queue:
        node = queue.popleft()
        if node == exit_id:
            return True
        for nxt in adjacency.get(node, []):
            if nxt not in visited:
                visited.add(nxt)
                queue.append(nxt)
    return False


class TestDAGProperties:
    def setup_method(self):
        self.gen = StateTraversalGenerator()

    def test_generated_dag_is_acyclic(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        assert is_dag(nodes, edges, entry), "Generated DAG has a cycle"

    def test_generated_dag_has_entry_node(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        node_ids = {n["id"] for n in nodes}
        assert entry in node_ids

    def test_generated_dag_has_exit_node(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        node_ids = {n["id"] for n in nodes}
        assert exit_node in node_ids

    def test_entry_and_exit_are_different(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        assert entry != exit_node

    def test_path_from_entry_to_exit_exists(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        assert has_path(edges, entry, exit_node), "No path from entry to exit"

    def test_minimum_node_count(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 3)
        assert len(nodes) >= 3

    def test_minimum_edge_count(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 3)
        assert len(edges) >= 2

    def test_exit_node_is_terminal(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        exit_node_obj = next(n for n in nodes if n["id"] == exit_node)
        assert exit_node_obj["type"] == "terminal"

    def test_entry_node_not_fault_eligible(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        entry_node_obj = next(n for n in nodes if n["id"] == entry)
        assert entry_node_obj.get("fault_eligible", True) is False


class TestFaultInjection:
    def test_correct_number_of_faults(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 10)
        faults = _inject_faults(rng, nodes, 3, entry, exit_node)
        assert len(faults) == 3

    def test_faults_have_required_fields(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 10)
        faults = _inject_faults(rng, nodes, 2, entry, exit_node)
        for fault in faults:
            assert "fault_id" in fault
            assert "type" in fault
            assert "target_node" in fault
            assert "effect" in fault
            assert "detectable" in fault

    def test_fault_ids_start_with_fault(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 10)
        faults = _inject_faults(rng, nodes, 2, entry, exit_node)
        for fault in faults:
            assert fault["fault_id"].startswith("fault_")

    def test_faults_target_eligible_nodes_only(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 10)
        eligible_ids = {n["id"] for n in nodes if n.get("fault_eligible", True)}
        faults = _inject_faults(rng, nodes, 3, entry, exit_node)
        for fault in faults:
            assert fault["target_node"] in eligible_ids

    def test_zero_faults(self):
        import random
        rng = random.Random(42)
        nodes, edges, entry, exit_node = _generate_dag(rng, 8)
        faults = _inject_faults(rng, nodes, 0, entry, exit_node)
        assert faults == []


class TestSolver:
    def setup_method(self):
        self.gen = StateTraversalGenerator()

    def _make_params(self, seed: str = "test42", node_count: int = 8, fault_count: int = 2) -> dict:
        full = self.gen.generate(
            difficulty={"node_count": node_count, "fault_count": fault_count},
            seed=seed,
        )
        # Return params without expected_solution for direct solving
        return {
            "graph": full["graph"],
            "faults": full["faults"],
        }

    def test_solver_returns_path(self):
        params = self._make_params()
        solution = solve_dag(params)
        assert "optimal_path" in solution
        assert isinstance(solution["optimal_path"], list)
        assert len(solution["optimal_path"]) >= 2

    def test_solver_path_starts_at_entry(self):
        full = self.gen.generate(difficulty={"node_count": 8}, seed="test42")
        params = {"graph": full["graph"], "faults": full["faults"]}
        solution = solve_dag(params)
        assert solution["optimal_path"][0] == full["graph"]["entry_node"]

    def test_solver_path_ends_at_exit(self):
        full = self.gen.generate(difficulty={"node_count": 8}, seed="test42")
        params = {"graph": full["graph"], "faults": full["faults"]}
        solution = solve_dag(params)
        assert solution["optimal_path"][-1] == full["graph"]["exit_node"]

    def test_solver_detects_faults(self):
        full = self.gen.generate(difficulty={"node_count": 10, "fault_count": 3}, seed="faulttest")
        params = {"graph": full["graph"], "faults": full["faults"]}
        solution = solve_dag(params)
        # All detectable faults on the path should be detected
        expected_fault_ids = {f["fault_id"] for f in full["faults"] if f.get("detectable", True)}
        detected = set(solution["detected_faults"])
        # Detected faults should be a subset of injected detectable faults
        assert detected <= expected_fault_ids

    def test_solver_computes_state_hash(self):
        params = self._make_params()
        solution = solve_dag(params)
        assert "final_state_hash" in solution
        # Should be a valid 64-char hex string
        assert len(solution["final_state_hash"]) == 64
        bytes.fromhex(solution["final_state_hash"])

    def test_solver_matches_expected_solution(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="match42")
        params = {"graph": full["graph"], "faults": full["faults"]}
        solution = solve_dag(params)
        expected = full["expected_solution"]
        assert solution["optimal_path"] == expected["optimal_path"]
        assert set(solution["detected_faults"]) == set(expected["detected_faults"])
        assert solution["final_state_hash"] == expected["final_state_hash"]

    def test_agent_solver_matches_verifier(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="agent42")
        params = {"graph": full["graph"], "faults": full["faults"]}
        verifier_solution = solve_dag(params)
        agent_solution = agent_solve(params)
        assert verifier_solution["optimal_path"] == agent_solution["optimal_path"]
        assert set(verifier_solution["detected_faults"]) == set(agent_solution["detected_faults"])
        assert verifier_solution["final_state_hash"] == agent_solution["final_state_hash"]


class TestVerifier:
    def setup_method(self):
        self.gen = StateTraversalGenerator()
        self.verifier = StateTraversalVerifier()

    def test_verifier_accepts_correct_solution(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="verify42")
        params = {"graph": full["graph"], "faults": full["faults"], "expected_solution": full["expected_solution"]}
        solution = self.verifier.solve(params)
        assert self.verifier.verify(params, solution) is True

    def test_verifier_accepts_agent_solution(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="agentverify42")
        params = {"graph": full["graph"], "faults": full["faults"], "expected_solution": full["expected_solution"]}
        agent_solution = agent_solve(params)
        assert self.verifier.verify(params, agent_solution) is True

    def test_verifier_rejects_wrong_path(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 0}, seed="wrongpath42")
        params = {"graph": full["graph"], "faults": full["faults"], "expected_solution": full["expected_solution"]}
        bad_solution = {
            "optimal_path": ["wrong_node_a", "wrong_node_b"],
            "detected_faults": [],
            "final_state_hash": full["expected_solution"]["final_state_hash"],
        }
        assert self.verifier.verify(params, bad_solution) is False

    def test_verifier_rejects_missed_faults(self):
        full = self.gen.generate(difficulty={"node_count": 10, "fault_count": 2}, seed="missedFault42")
        params = {"graph": full["graph"], "faults": full["faults"], "expected_solution": full["expected_solution"]}
        correct = self.verifier.solve(params)
        bad_solution = {
            "optimal_path": correct["optimal_path"],
            "detected_faults": [],  # missed all faults
            "final_state_hash": correct["final_state_hash"],
        }
        # If expected has faults on path, this should fail
        if full["expected_solution"]["detected_faults"]:
            assert self.verifier.verify(params, bad_solution) is False

    def test_verifier_rejects_wrong_hash(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 0}, seed="wronghash42")
        params = {"graph": full["graph"], "faults": full["faults"], "expected_solution": full["expected_solution"]}
        correct = self.verifier.solve(params)
        bad_solution = {
            "optimal_path": correct["optimal_path"],
            "detected_faults": correct["detected_faults"],
            "final_state_hash": "a" * 64,  # wrong hash
        }
        assert self.verifier.verify(params, bad_solution) is False


class TestSeedReproducibility:
    def setup_method(self):
        self.gen = StateTraversalGenerator()

    def test_same_seed_produces_same_dag(self):
        full_a = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="repro42")
        full_b = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="repro42")
        assert full_a["graph"]["nodes"] == full_b["graph"]["nodes"]
        assert full_a["graph"]["edges"] == full_b["graph"]["edges"]
        assert full_a["expected_solution"] == full_b["expected_solution"]

    def test_different_seeds_produce_different_solutions(self):
        full_a = self.gen.generate(difficulty={"node_count": 10, "fault_count": 2}, seed="seed_aaa")
        full_b = self.gen.generate(difficulty={"node_count": 10, "fault_count": 2}, seed="seed_bbb")
        # Different seeds should produce different state hashes (very likely)
        assert full_a["expected_solution"]["final_state_hash"] != full_b["expected_solution"]["final_state_hash"]

    def test_solution_is_deterministic_for_same_dag(self):
        full = self.gen.generate(difficulty={"node_count": 8, "fault_count": 2}, seed="det42")
        params = {"graph": full["graph"], "faults": full["faults"]}
        sol_a = solve_dag(params)
        sol_b = solve_dag(params)
        assert sol_a["optimal_path"] == sol_b["optimal_path"]
        assert sol_a["final_state_hash"] == sol_b["final_state_hash"]
