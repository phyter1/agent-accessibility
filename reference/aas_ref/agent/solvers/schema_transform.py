from aas_ref.provider.challenges.schema_transform import apply_transforms


def solve(params: dict) -> dict:
    """
    Solve a schema_transform challenge.

    Params:
        input_data: list of objects
        transforms: list of transform operations

    Returns:
        {"result": [...]}
    """
    result = apply_transforms(params["input_data"], params["transforms"])
    return {"result": result}
