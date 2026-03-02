import httpx


class DiscoveryClient:
    """Fetches and caches AAS manifest and handshake wire documents."""

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self.manifest: dict | None = None
        self.wire: dict | None = None
        self.etag: str | None = None

    async def discover(self, client: httpx.AsyncClient) -> tuple[dict, dict]:
        """
        Fetch manifest and wire protocol.
        Caches etag for staleness detection.
        Returns (manifest, wire).
        """
        resp = await client.get(f"{self.base_url}/.well-known/aas.json")
        resp.raise_for_status()
        self.manifest = resp.json()
        self.etag = self.manifest.get("manifest_etag")

        wire_url = self.manifest["handshake"]["discovery_url"]
        resp = await client.get(wire_url)
        resp.raise_for_status()
        self.wire = resp.json()

        return self.manifest, self.wire
