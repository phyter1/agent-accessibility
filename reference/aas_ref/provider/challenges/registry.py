from .compute_chain import ComputeChainGenerator, ComputeChainVerifier
from .schema_transform import SchemaTransformGenerator, SchemaTransformVerifier
from .state_traversal import StateTraversalGenerator, StateTraversalVerifier

GENERATORS: dict[str, type] = {
    "compute_chain": ComputeChainGenerator,
    "schema_transform": SchemaTransformGenerator,
    "state_traversal": StateTraversalGenerator,
}

VERIFIERS: dict[str, type] = {
    "compute_chain": ComputeChainVerifier,
    "schema_transform": SchemaTransformVerifier,
    "state_traversal": StateTraversalVerifier,
}


def get_generator(type_id: str):
    return GENERATORS[type_id]()


def get_verifier(type_id: str):
    return VERIFIERS[type_id]()
