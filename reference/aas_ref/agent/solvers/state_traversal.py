from aas_ref.provider.challenges.state_traversal import solve_dag


def solve(params: dict) -> dict:
    """
    Solve a state_traversal challenge.

    Params:
        graph: DAG with nodes, edges, entry_node, exit_node
        faults: list of injected faults

    Returns:
        {
            "optimal_path": [node_id, ...],
            "detected_faults": [fault_id, ...],
            "final_state_hash": <hex>,
        }
    """
    return solve_dag(params)
