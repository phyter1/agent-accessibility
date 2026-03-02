from typing import Protocol


class ChallengeGenerator(Protocol):
    def generate(self, difficulty: dict | None = None, seed: str | None = None) -> dict:
        """Generate challenge params. Returns params dict."""
        ...


class ChallengeVerifier(Protocol):
    def verify(self, params: dict, response: dict) -> bool:
        """Verify agent response against params. Returns True if correct."""
        ...

    def solve(self, params: dict) -> dict:
        """Solve the challenge (provider must verify solvability). Returns expected response."""
        ...
