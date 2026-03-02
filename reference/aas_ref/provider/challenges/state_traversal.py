"""
State traversal challenge: procedurally generated DAG with fault injection.

The DAG consists of typed nodes (transform, validate, branch, merge, terminal)
connected by directed edges. The solver finds the optimal path from entry to
exit, detects injected faults, and computes the final state hash.
"""
import hashlib
import random
import secrets
import uuid

from aas_ref.crypto.canonicalize import canonical_hash


# ---------------------------------------------------------------------------
# Node/edge helpers
# ---------------------------------------------------------------------------

def _node_id(prefix: str, idx: int) -> str:
    return f"{prefix}_{idx:03d}"


# ---------------------------------------------------------------------------
# Core traversal logic (shared by provider verifier + agent solver)
# ---------------------------------------------------------------------------

def solve_dag(params: dict) -> dict:
    """
    Traverse the DAG, detect faults, compute final state hash.

    Returns:
        {
            "optimal_path": [node_id, ...],
            "detected_faults": [fault_id, ...],
            "final_state_hash": <hex>,
        }
    """
    graph = params["graph"]
    faults: list[dict] = params.get("faults", [])

    # Build adjacency and lookup structures
    nodes_by_id: dict[str, dict] = {n["id"]: n for n in graph["nodes"]}
    # edges keyed by from_node -> list of edges
    edges_from: dict[str, list[dict]] = {}
    for edge in graph["edges"]:
        src = edge.get("from_", edge.get("from"))
        edges_from.setdefault(src, []).append(edge)

    entry = graph["entry_node"]
    exit_node = graph["exit_node"]

    # Build fault index keyed by target node
    faults_by_node: dict[str, list[dict]] = {}
    for fault in faults:
        faults_by_node.setdefault(fault["target_node"], []).append(fault)

    # BFS to find shortest path from entry to exit
    from collections import deque
    queue: deque[list[str]] = deque([[entry]])
    visited: set[str] = {entry}
    optimal_path: list[str] = []

    while queue:
        path = queue.popleft()
        current = path[-1]
        if current == exit_node:
            optimal_path = path
            break
        for edge in edges_from.get(current, []):
            nxt = edge["to"]
            if nxt not in visited:
                visited.add(nxt)
                queue.append(path + [nxt])

    if not optimal_path:
        raise ValueError("No path found from entry to exit in DAG")

    # Simulate traversal along path: compute state and detect faults
    state: dict = dict(nodes_by_id[entry].get("state", {}))
    detected_faults: list[str] = []

    for node_id in optimal_path:
        node = nodes_by_id[node_id]
        node_type = node["type"]
        node_faults = faults_by_node.get(node_id, [])

        # Detect detectable faults at this node
        for fault in node_faults:
            if fault.get("detectable", True):
                detected_faults.append(fault["fault_id"])

        # Apply node state mutation
        if node_type == "transform":
            mutation = node.get("state", {}).get("mutation", {})
            for key, value in mutation.items():
                state[key] = value
        elif node_type == "validate":
            # Validate invariant — we don't raise, just record
            pass
        # branch, merge, terminal: no state mutation beyond passing through

    # Compute final state hash using JCS canonical hash
    final_state_hash = canonical_hash(state)

    return {
        "optimal_path": optimal_path,
        "detected_faults": detected_faults,
        "final_state_hash": final_state_hash,
    }


# ---------------------------------------------------------------------------
# DAG generator
# ---------------------------------------------------------------------------

class StateTraversalGenerator:
    def generate(self, difficulty: dict | None = None, seed: str | None = None) -> dict:
        """
        Generate a DAG conforming to the state grammar schema.
        Uses seeded PRNG for reproducibility.
        Returns full grammar dict including expected_solution.
        """
        diff = difficulty or {}
        node_count = diff.get("node_count", 8)
        fault_count = diff.get("fault_count", 2)

        node_count = max(3, min(20, node_count))
        fault_count = max(0, min(5, fault_count))

        rng = random.Random(seed) if seed else random.Random()
        challenge_seed = seed or secrets.token_hex(16)

        nodes, edges, entry_id, exit_id = _generate_dag(rng, node_count)
        faults = _inject_faults(rng, nodes, fault_count, entry_id, exit_id)

        params = {
            "graph": {
                "nodes": nodes,
                "edges": edges,
                "entry_node": entry_id,
                "exit_node": exit_id,
            },
            "faults": faults,
        }

        solution = solve_dag(params)

        return {
            "grammar_version": "0.6.0",
            "challenge_id": secrets.token_hex(8),
            "seed": challenge_seed,
            "graph": params["graph"],
            "faults": faults,
            "difficulty": {
                "node_count": node_count,
                "fault_count": fault_count,
            },
            "expected_solution": solution,
        }


def _generate_dag(rng: random.Random, node_count: int) -> tuple[list, list, str, str]:
    """
    Generate a layered DAG with guaranteed path from entry to exit.

    Returns (nodes, edges, entry_id, exit_id).
    """
    # Node types for intermediate nodes (excluding terminal)
    intermediate_types = ["transform", "validate", "branch", "merge"]

    # Create entry node
    entry_id = "entry_node"
    exit_id = "exit_node"

    nodes: list[dict] = []
    intermediate_count = node_count - 2  # subtract entry and exit

    # Entry node (transform type)
    nodes.append({
        "id": entry_id,
        "type": "transform",
        "state": {"mutation": {"step": 0, "value": 0}},
        "fault_eligible": False,
    })

    # Intermediate nodes arranged in layers for DAG guarantee
    intermediate_ids: list[str] = []
    for i in range(intermediate_count):
        node_id = _node_id("node", i)
        node_type = rng.choice(intermediate_types)
        state: dict = {}
        if node_type == "transform":
            state["mutation"] = {f"step_{i}": i + 1}
        elif node_type == "validate":
            state["invariant"] = f"step_{i} >= 0"
        node: dict = {
            "id": node_id,
            "type": node_type,
            "state": state,
            "fault_eligible": True,
        }
        nodes.append(node)
        intermediate_ids.append(node_id)

    # Exit node (terminal)
    nodes.append({
        "id": exit_id,
        "type": "terminal",
        "state": {},
        "fault_eligible": False,
    })

    # Build edges: guarantee a main chain entry -> n0 -> n1 -> ... -> exit
    edges: list[dict] = []

    if intermediate_ids:
        # Main chain
        edges.append({"from_": entry_id, "to": intermediate_ids[0]})
        for i in range(len(intermediate_ids) - 1):
            edges.append({"from_": intermediate_ids[i], "to": intermediate_ids[i + 1]})
        edges.append({"from_": intermediate_ids[-1], "to": exit_id})

        # Add a few shortcut edges for variety (preserving DAG property: only forward)
        for i in range(len(intermediate_ids)):
            # With 20% chance, add a skip edge skipping one node
            if i + 2 < len(intermediate_ids) and rng.random() < 0.2:
                frm = intermediate_ids[i]
                to = intermediate_ids[i + 2]
                edges.append({"from_": frm, "to": to})
    else:
        # Degenerate: direct edge entry -> exit
        edges.append({"from_": entry_id, "to": exit_id})

    return nodes, edges, entry_id, exit_id


def _inject_faults(
    rng: random.Random,
    nodes: list[dict],
    fault_count: int,
    entry_id: str,
    exit_id: str,
) -> list[dict]:
    """Inject faults into fault-eligible nodes."""
    fault_types = ["state_corruption", "invariant_violation"]
    eligible = [n for n in nodes if n.get("fault_eligible", True)]

    if not eligible:
        return []

    fault_count = min(fault_count, len(eligible))
    targets = rng.sample(eligible, fault_count)

    faults: list[dict] = []
    for i, node in enumerate(targets):
        fault_type = rng.choice(fault_types)
        fault_id = f"fault_{node['id']}_{i:02d}"
        fault: dict = {
            "fault_id": fault_id,
            "type": fault_type,
            "target_node": node["id"],
            "effect": {"description": f"Injected {fault_type} at {node['id']}"},
            "detectable": True,
        }
        faults.append(fault)

    return faults


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

class StateTraversalVerifier:
    def verify(self, params: dict, response: dict) -> bool:
        """
        Verify:
        - response["optimal_path"] matches expected
        - response["detected_faults"] matches expected (set comparison)
        - response["final_state_hash"] matches expected
        """
        expected = params.get("expected_solution")
        if expected is None:
            expected = self.solve(params)

        if response.get("optimal_path") != expected["optimal_path"]:
            return False
        if set(response.get("detected_faults", [])) != set(expected["detected_faults"]):
            return False
        if response.get("final_state_hash") != expected["final_state_hash"]:
            return False
        return True

    def solve(self, params: dict) -> dict:
        """Solve the DAG. Returns solution dict."""
        return solve_dag(params)
