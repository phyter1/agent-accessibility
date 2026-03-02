import argparse
import asyncio
import json

from aas_ref.agent.client import AASAgentClient


def main() -> None:
    parser = argparse.ArgumentParser(prog="aas-agent", description="AAS Agent CLI")
    subparsers = parser.add_subparsers(dest="command")

    # discover
    discover_p = subparsers.add_parser("discover", help="Fetch and display manifest")
    discover_p.add_argument("url", help="Provider base URL")

    # auth
    auth_p = subparsers.add_parser("auth", help="Authenticate and get token")
    auth_p.add_argument("url", help="Provider base URL")
    auth_p.add_argument(
        "--assurance", "-a", default="A1", choices=["A0", "A1", "A2"]
    )
    auth_p.add_argument("--agent-id", default="agent://cli-client/v1")

    # request
    req_p = subparsers.add_parser("request", help="Make authenticated request")
    req_p.add_argument("url", help="Provider base URL")
    req_p.add_argument("method", choices=["GET", "POST", "PUT", "DELETE"])
    req_p.add_argument("path", help="API path (e.g., /v1/tasks)")
    req_p.add_argument("--assurance", "-a", default="A1")
    req_p.add_argument("--data", "-d", help="JSON body")
    req_p.add_argument("--agent-id", default="agent://cli-client/v1")

    args = parser.parse_args()

    if args.command == "discover":
        asyncio.run(_discover(args))
    elif args.command == "auth":
        asyncio.run(_auth(args))
    elif args.command == "request":
        asyncio.run(_request(args))
    else:
        parser.print_help()


async def _discover(args) -> None:
    async with AASAgentClient(args.url) as client:
        manifest, wire = await client.discover()
        print(json.dumps(manifest, indent=2))


async def _auth(args) -> None:
    async with AASAgentClient(args.url, agent_id=args.agent_id) as client:
        await client.discover()
        session = await client.authenticate(assurance=args.assurance)
        print(f"Authenticated at {session.assurance_level}")
        print(f"Token: {session.access_token[:50]}...")
        print(f"Scopes: {session.scopes}")


async def _request(args) -> None:
    async with AASAgentClient(args.url, agent_id=args.agent_id) as client:
        await client.discover()
        await client.authenticate(assurance=args.assurance)
        data = json.loads(args.data) if args.data else None
        resp = await client.request(args.method, args.path, json=data)
        print(f"Status: {resp.status_code}")
        try:
            print(json.dumps(resp.json(), indent=2))
        except Exception:
            print(resp.text)


if __name__ == "__main__":
    main()
