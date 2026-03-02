from pydantic import BaseModel, Field, model_validator

from .enums import ChallengeLifecycle, MinimumAssuranceForChallenge, DifficultyParameterType


class ChallengeItem(BaseModel):
    """A single challenge issued to an agent."""
    type_id: str
    challenge_params: dict


class ChallengeResponseItem(BaseModel):
    """An agent's response to a single challenge."""
    type_id: str
    response: dict


# --- Challenge catalog models ---

class DifficultyParameter(BaseModel):
    """A named difficulty parameter with optional bounds."""
    name: str
    type: DifficultyParameterType
    description: str
    minimum: float | None = None
    maximum: float | None = None


class DifficultySpec(BaseModel):
    """Difficulty specification for a challenge type."""
    parameters: list[DifficultyParameter] | None = None
    # normative_ranges keys are assurance levels A1/A2/A3; values are free-form dicts
    normative_ranges: dict[str, dict] | None = None


class ChallengeCatalogEntry(BaseModel):
    """A single challenge type entry in the catalog.

    Schema: aas-challenge-catalog-v0.6.schema.json #/$defs/challengeType
    """
    type_id: str = Field(pattern=r"^[a-z0-9_]+$")
    version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    lifecycle: ChallengeLifecycle
    minimum_assurance_level: MinimumAssuranceForChallenge
    description: str = Field(min_length=1)
    time_limit_ms: int = Field(ge=100, le=60000)
    params_schema_uri: str
    mvcs_required: bool = False
    difficulty: DifficultySpec | None = None
    minimum_supported_until: str | None = None
    replacement_type_id: str | None = Field(default=None, pattern=r"^[a-z0-9_]+$")

    @model_validator(mode="after")
    def validate_lifecycle_rules(self) -> "ChallengeCatalogEntry":
        if self.lifecycle == ChallengeLifecycle.DEPRECATED and self.minimum_supported_until is None:
            raise ValueError("minimum_supported_until is required when lifecycle is 'deprecated'")
        if self.lifecycle == ChallengeLifecycle.REMOVED and self.mvcs_required:
            raise ValueError("mvcs_required must be false when lifecycle is 'removed'")
        return self


class ChallengeCatalog(BaseModel):
    """Versioned catalog of challenge types.

    Schema: aas-challenge-catalog-v0.6.schema.json
    """
    catalog_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    published_at: str | None = None
    challenge_types: list[ChallengeCatalogEntry] = Field(min_length=1)


# --- State traversal grammar models ---

class GraphNode(BaseModel):
    """A node in the state traversal DAG."""
    id: str = Field(pattern=r"^[a-z0-9_]+$")
    type: str  # NodeType enum values: transform, validate, branch, merge, terminal
    state: dict
    invariant: str | None = None
    fault_eligible: bool = True


class GraphEdge(BaseModel):
    """A directed edge in the state traversal DAG."""
    from_: str = Field(alias="from")
    to: str
    condition: str | None = None
    weight: float | None = Field(default=None, ge=0, le=1)

    model_config = {"populate_by_name": True}


class DirectedAcyclicGraph(BaseModel):
    """The DAG for a state traversal challenge."""
    nodes: list[GraphNode] = Field(min_length=3)
    edges: list[GraphEdge] = Field(min_length=2)
    entry_node: str
    exit_node: str


class Fault(BaseModel):
    """An injected fault in the state traversal challenge."""
    fault_id: str = Field(pattern=r"^fault_[a-z0-9_]+$")
    type: str  # FaultType enum values
    target_node: str
    effect: dict
    detectable: bool = True


class DifficultyParameters(BaseModel):
    """Difficulty parameters for a generated challenge instance."""
    node_count: int | None = Field(default=None, ge=3, le=50)
    edge_density: float | None = Field(default=None, ge=1.0, le=3.0)
    fault_count: int | None = Field(default=None, ge=0, le=10)
    branch_factor: float | None = Field(default=None, ge=1.0, le=4.0)


class ChallengeSolution(BaseModel):
    """Expected solution for a state traversal challenge."""
    optimal_path: list[str] = Field(min_length=2)
    detected_faults: list[str]
    final_state_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    alternative_paths: list[list[str]] | None = None


class StateTraversalChallenge(BaseModel):
    """A procedurally generated state traversal challenge instance.

    Schema: aas-challenge-state-grammar-v0.6.schema.json
    """
    grammar_version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    challenge_id: str | None = Field(default=None, min_length=8)
    seed: str | None = None
    graph: DirectedAcyclicGraph
    faults: list[Fault]
    difficulty: DifficultyParameters | None = None
    time_limit_ms: int | None = Field(default=None, ge=1000, le=30000)
    expected_solution: ChallengeSolution
