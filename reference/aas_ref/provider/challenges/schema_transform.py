import base64
import hashlib
import secrets
import string


def _apply_filter(data: list, op: dict) -> list:
    field = op["field"]
    operator = op["operator"]
    value = op["value"]

    def matches(item: dict) -> bool:
        item_val = item.get(field)
        if operator == "eq":
            return item_val == value
        elif operator == "ne":
            return item_val != value
        elif operator == "gt":
            return item_val is not None and item_val > value
        elif operator == "lt":
            return item_val is not None and item_val < value
        elif operator == "gte":
            return item_val is not None and item_val >= value
        elif operator == "lte":
            return item_val is not None and item_val <= value
        elif operator == "contains":
            return isinstance(item_val, str) and value in item_val
        return False

    return [item for item in data if matches(item)]


def _apply_sort(data: list, op: dict) -> list:
    field = op["field"]
    direction = op.get("direction", "asc")
    return sorted(data, key=lambda item: item.get(field, ""), reverse=(direction == "desc"))


def _apply_project(data: list, op: dict) -> list:
    fields = op["fields"]
    return [{k: item[k] for k in fields if k in item} for item in data]


def _apply_encode(data: list, op: dict) -> list:
    field = op["field"]
    encoding = op["encoding"]
    result = []
    for item in data:
        item = dict(item)
        if field in item:
            val = str(item[field])
            if encoding == "base64":
                item[field] = base64.b64encode(val.encode()).decode()
            elif encoding == "sha256":
                item[field] = hashlib.sha256(val.encode()).hexdigest()
            elif encoding == "uppercase":
                item[field] = val.upper()
            elif encoding == "lowercase":
                item[field] = val.lower()
        result.append(item)
    return result


def apply_transforms(input_data: list, transforms: list) -> list:
    """Apply a sequence of transform operations to the input data."""
    data = [dict(item) for item in input_data]
    for op in transforms:
        op_type = op["op"]
        if op_type == "filter":
            data = _apply_filter(data, op)
        elif op_type == "sort":
            data = _apply_sort(data, op)
        elif op_type == "project":
            data = _apply_project(data, op)
        elif op_type == "encode":
            data = _apply_encode(data, op)
    return data


def _random_name(rng: secrets.SystemRandom | None = None) -> str:
    first_names = ["alice", "bob", "carol", "dave", "eve", "frank", "grace", "henry"]
    last_names = ["smith", "jones", "brown", "taylor", "wilson", "davis", "white"]
    import random
    r = rng or random
    return f"{r.choice(first_names)} {r.choice(last_names)}"


def _random_email(name: str) -> str:
    local = name.replace(" ", ".").lower()
    domains = ["example.com", "test.org", "mail.net"]
    import random
    return f"{local}@{random.choice(domains)}"


class SchemaTransformGenerator:
    def generate(self, difficulty: dict | None = None, seed: str | None = None) -> dict:
        """
        Generate schema_transform params with a random JSON array and transform pipeline.
        """
        import random
        rng = random.Random(seed) if seed else random.Random()

        item_count = rng.randint(10, 30)
        items = []
        for i in range(item_count):
            age = rng.randint(10, 80)
            name = f"user_{i:03d}"
            email = f"user_{i:03d}@example.com"
            score = round(rng.uniform(0.0, 100.0), 2)
            items.append({"id": i, "name": name, "email": email, "age": age, "score": score})

        transforms = []

        # Always add a filter on age to reduce data
        min_age = rng.randint(15, 25)
        transforms.append({"op": "filter", "field": "age", "operator": "gte", "value": min_age})

        # Sort by name
        transforms.append({"op": "sort", "field": "name", "direction": "asc"})

        # Project to a subset of fields
        transforms.append({"op": "project", "fields": ["name", "email", "age"]})

        # Encode email as sha256
        transforms.append({"op": "encode", "field": "email", "encoding": "sha256"})

        return {
            "input_data": items,
            "transforms": transforms,
        }


class SchemaTransformVerifier:
    def verify(self, params: dict, response: dict) -> bool:
        """Verify response["result"] matches expected transform output."""
        expected = self.solve(params)
        return response.get("result") == expected["result"]

    def solve(self, params: dict) -> dict:
        """Apply transforms. Returns {"result": [...]}."""
        result = apply_transforms(params["input_data"], params["transforms"])
        return {"result": result}
