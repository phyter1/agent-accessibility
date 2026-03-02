"""Unit tests for schema_transform challenge."""
import pytest

from aas_ref.provider.challenges.schema_transform import (
    SchemaTransformGenerator,
    SchemaTransformVerifier,
    apply_transforms,
)
from aas_ref.agent.solvers.schema_transform import solve as agent_solve


SAMPLE_DATA = [
    {"name": "alice", "age": 30, "email": "alice@example.com", "score": 85.0},
    {"name": "bob", "age": 17, "email": "bob@example.com", "score": 72.0},
    {"name": "carol", "age": 25, "email": "carol@example.com", "score": 91.0},
    {"name": "dave", "age": 40, "email": "dave@example.com", "score": 60.0},
    {"name": "eve", "age": 15, "email": "eve@example.com", "score": 55.0},
]


class TestFilterTransform:
    def test_filter_eq(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "name", "operator": "eq", "value": "alice"}])
        assert len(result) == 1
        assert result[0]["name"] == "alice"

    def test_filter_ne(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "name", "operator": "ne", "value": "alice"}])
        assert all(r["name"] != "alice" for r in result)
        assert len(result) == 4

    def test_filter_gt(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "age", "operator": "gt", "value": 25}])
        assert all(r["age"] > 25 for r in result)

    def test_filter_lt(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "age", "operator": "lt", "value": 25}])
        assert all(r["age"] < 25 for r in result)

    def test_filter_gte(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "age", "operator": "gte", "value": 25}])
        assert all(r["age"] >= 25 for r in result)
        assert len(result) == 3  # alice(30), carol(25), dave(40)

    def test_filter_lte(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "age", "operator": "lte", "value": 17}])
        assert all(r["age"] <= 17 for r in result)
        assert len(result) == 2  # bob(17), eve(15)

    def test_filter_contains(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "filter", "field": "email", "operator": "contains", "value": "carol"}])
        assert len(result) == 1
        assert result[0]["name"] == "carol"


class TestSortTransform:
    def test_sort_asc(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "sort", "field": "name", "direction": "asc"}])
        names = [r["name"] for r in result]
        assert names == sorted(names)

    def test_sort_desc(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "sort", "field": "name", "direction": "desc"}])
        names = [r["name"] for r in result]
        assert names == sorted(names, reverse=True)

    def test_sort_numeric_asc(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "sort", "field": "age", "direction": "asc"}])
        ages = [r["age"] for r in result]
        assert ages == sorted(ages)

    def test_sort_is_stable(self):
        # Stable sort: equal keys preserve original order
        data = [{"name": "a", "age": 1}, {"name": "b", "age": 1}, {"name": "c", "age": 1}]
        result = apply_transforms(data, [{"op": "sort", "field": "age", "direction": "asc"}])
        assert [r["name"] for r in result] == ["a", "b", "c"]


class TestProjectTransform:
    def test_project_keeps_specified_fields(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "project", "fields": ["name", "age"]}])
        for item in result:
            assert set(item.keys()) == {"name", "age"}

    def test_project_removes_other_fields(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "project", "fields": ["name"]}])
        for item in result:
            assert "email" not in item
            assert "age" not in item

    def test_project_missing_fields_skipped(self):
        result = apply_transforms(SAMPLE_DATA, [{"op": "project", "fields": ["name", "nonexistent"]}])
        for item in result:
            assert "name" in item
            assert "nonexistent" not in item


class TestEncodeTransform:
    def test_encode_base64(self):
        import base64
        result = apply_transforms(
            [{"email": "test@example.com"}],
            [{"op": "encode", "field": "email", "encoding": "base64"}]
        )
        expected = base64.b64encode(b"test@example.com").decode()
        assert result[0]["email"] == expected

    def test_encode_sha256(self):
        import hashlib
        result = apply_transforms(
            [{"email": "test@example.com"}],
            [{"op": "encode", "field": "email", "encoding": "sha256"}]
        )
        expected = hashlib.sha256(b"test@example.com").hexdigest()
        assert result[0]["email"] == expected

    def test_encode_uppercase(self):
        result = apply_transforms(
            [{"name": "alice"}],
            [{"op": "encode", "field": "name", "encoding": "uppercase"}]
        )
        assert result[0]["name"] == "ALICE"

    def test_encode_lowercase(self):
        result = apply_transforms(
            [{"name": "ALICE"}],
            [{"op": "encode", "field": "name", "encoding": "lowercase"}]
        )
        assert result[0]["name"] == "alice"

    def test_encode_missing_field_is_noop(self):
        # Field not in item: item returned unchanged
        result = apply_transforms(
            [{"name": "alice"}],
            [{"op": "encode", "field": "nonexistent", "encoding": "sha256"}]
        )
        assert result[0] == {"name": "alice"}


class TestComposedPipeline:
    def test_filter_then_sort(self):
        result = apply_transforms(SAMPLE_DATA, [
            {"op": "filter", "field": "age", "operator": "gte", "value": 25},
            {"op": "sort", "field": "name", "direction": "asc"},
        ])
        assert all(r["age"] >= 25 for r in result)
        names = [r["name"] for r in result]
        assert names == sorted(names)

    def test_filter_sort_project_encode(self):
        result = apply_transforms(SAMPLE_DATA, [
            {"op": "filter", "field": "age", "operator": "gte", "value": 18},
            {"op": "sort", "field": "name", "direction": "asc"},
            {"op": "project", "fields": ["name", "email"]},
            {"op": "encode", "field": "email", "encoding": "sha256"},
        ])
        for item in result:
            assert set(item.keys()) == {"name", "email"}
            # email should be a 64-char hex string (sha256)
            assert len(item["email"]) == 64


class TestSchemaTransformGenerator:
    def setup_method(self):
        self.gen = SchemaTransformGenerator()

    def test_generate_returns_required_fields(self):
        params = self.gen.generate()
        assert "input_data" in params
        assert "transforms" in params

    def test_input_data_is_list(self):
        params = self.gen.generate()
        assert isinstance(params["input_data"], list)
        assert len(params["input_data"]) > 0

    def test_transforms_is_list(self):
        params = self.gen.generate()
        assert isinstance(params["transforms"], list)
        assert len(params["transforms"]) > 0


class TestSchemaTransformVerifier:
    def setup_method(self):
        self.gen = SchemaTransformGenerator()
        self.verifier = SchemaTransformVerifier()

    def test_solve_returns_result(self):
        params = self.gen.generate()
        solution = self.verifier.solve(params)
        assert "result" in solution
        assert isinstance(solution["result"], list)

    def test_verify_correct_solution_passes(self):
        params = self.gen.generate()
        solution = self.verifier.solve(params)
        assert self.verifier.verify(params, solution) is True

    def test_verify_wrong_result_fails(self):
        params = self.gen.generate()
        assert self.verifier.verify(params, {"result": [{"wrong": "data"}]}) is False

    def test_verify_empty_response_fails(self):
        params = self.gen.generate()
        assert self.verifier.verify(params, {}) is False

    def test_solver_and_agent_agree(self):
        params = self.gen.generate()
        verifier_solution = self.verifier.solve(params)
        agent_solution = agent_solve(params)
        assert verifier_solution["result"] == agent_solution["result"]

    def test_verifier_accepts_agent_solution(self):
        params = self.gen.generate()
        agent_solution = agent_solve(params)
        assert self.verifier.verify(params, agent_solution) is True

    def test_manual_pipeline(self):
        params = {
            "input_data": SAMPLE_DATA,
            "transforms": [
                {"op": "filter", "field": "age", "operator": "gte", "value": 18},
                {"op": "sort", "field": "name", "direction": "asc"},
                {"op": "project", "fields": ["name", "age"]},
            ],
        }
        solution = self.verifier.solve(params)
        agent_sol = agent_solve(params)
        assert solution["result"] == agent_sol["result"]
        # bob(17) and eve(15) should be excluded
        assert all(r["age"] >= 18 for r in solution["result"])
