from aas_ref.provider.challenges.compute_chain import _compute_chain


def solve(params: dict) -> dict:
    """
    Solve a compute_chain challenge.

    Params:
        seed: hex string
        chain_length: int
        hmac_interval: int
        hmac_key: hex string

    Returns:
        {"result": <hex string>}
    """
    result = _compute_chain(
        seed=params["seed"],
        chain_length=params["chain_length"],
        hmac_interval=params["hmac_interval"],
        hmac_key=params["hmac_key"],
    )
    return {"result": result}
