"""Serve the MCP endpoint on Astra's own HTTPS origin using its read-only feed keys."""
import re

import httpx
from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .server import FEED_URL, create_server

FEED_HOST = httpx.URL(FEED_URL).host
FEED_AUTHORIZATION = re.compile(r"(?i:Bearer) (astra_feed_[A-Za-z0-9_-]{43})")


class FeedKeyAuth:
    def __init__(self, app: ASGIApp, transport: httpx.AsyncBaseTransport | None):
        self.app = app
        self.transport = transport

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope["path"] != "/mcp":
            await JSONResponse({"detail": "Unknown endpoint."}, status_code=404)(scope, receive, send)
            return

        request = Request(scope)
        headers = request.headers.getlist("authorization")
        match = FEED_AUTHORIZATION.fullmatch(headers[0]) if len(headers) == 1 else None
        denied = JSONResponse({"detail": "A valid Astra feed API key is required."}, status_code=401,
                              headers={"WWW-Authenticate": 'Bearer realm="Astra feed"', "Cache-Control": "no-store"})
        if not match:
            await denied(scope, receive, send)
            return

        # This endpoint and the fixed feed URL are two interfaces to the same Astra resource.
        # Validate through Astra on every request so revocation also applies during discovery.
        async with httpx.AsyncClient(transport=self.transport, trust_env=False, timeout=20,
                                     headers={"Authorization": f"Bearer {match[1]}"}) as feed:
            try:
                check = await feed.get(FEED_URL, params={"qualification": "all", "limit": 1})
                status = check.status_code
            except httpx.RequestError:
                status = None
            if status in (401, 403):
                await denied(scope, receive, send)
                return
            if status != 200:
                response = JSONResponse({"detail": "Astra's feed is temporarily unavailable."}, status_code=503)
                await response(scope, receive, send)
                return
            request.state.feed_client = feed
            await self.app(scope, receive, send)


def create_app(transport: httpx.AsyncBaseTransport | None = None) -> Starlette:
    security = TransportSecuritySettings(allowed_hosts=[FEED_HOST, f"{FEED_HOST}:443"],
                                         allowed_origins=[f"https://{FEED_HOST}", "https://claude.ai"])
    app = create_server().streamable_http_app(stateless_http=True, json_response=True,
                                              transport_security=security, max_request_body_size=65_536)
    app.add_middleware(FeedKeyAuth, transport=transport)
    return app
