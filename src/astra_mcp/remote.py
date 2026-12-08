"""Streamable HTTP transport for the Astra feed."""
import os
from pathlib import Path

import httpx
from mcp.server.transport_security import RequestBodyLimitMiddleware, TransportSecuritySettings
from starlette.applications import Starlette
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from .oauth import FEED_KEY, ORIGIN, READ, RESOURCE_METADATA, Grants
from .oauth_http import feed_status, routes
from .server import FEED_URL, create_server

FEED_HOST = httpx.URL(FEED_URL).host


class FeedKeyAuth:
    def __init__(self, app: ASGIApp, grants: Grants, transport: httpx.AsyncBaseTransport | None):
        self.app = app
        self.grants = grants
        self.transport = transport

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["path"] != "/mcp":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        headers = request.headers.getlist("authorization")
        scheme, _, token = headers[0].partition(" ") if len(headers) == 1 else ("", "", "")
        key = None
        if scheme.lower() == "bearer":
            if FEED_KEY.fullmatch(token):
                key = token
            else:
                grant = self.grants.access(token)
                if grant:
                    _, key = grant
        challenge = f'Bearer resource_metadata="{RESOURCE_METADATA}", scope="{READ}"'
        denied = JSONResponse({"detail": "Authorize the Astra feed connection."}, status_code=401,
                              headers={"WWW-Authenticate": challenge, "Cache-Control": "no-store"})
        if not key:
            await denied(scope, receive, send)
            return

        async with httpx.AsyncClient(transport=self.transport, trust_env=False, timeout=20,
                                     headers={"Authorization": f"Bearer {key}"}) as feed:
            status = await feed_status(feed)
            if status in (401, 403):
                await denied(scope, receive, send)
                return
            if status != 200:
                response = JSONResponse({"detail": "Astra's feed is temporarily unavailable."}, status_code=503)
                await response(scope, receive, send)
                return
            request.state.feed_client = feed
            await self.app(scope, receive, send)


def create_app(transport: httpx.AsyncBaseTransport | None = None, state_dir: Path | None = None) -> Starlette:
    directory = state_dir or Path(os.environ.get("ASTRA_MCP_STATE_DIR", Path.home() / ".local/state/astra-mcp"))
    grants = Grants(directory)
    security = TransportSecuritySettings(allowed_hosts=[FEED_HOST, f"{FEED_HOST}:443"],
                                         allowed_origins=[ORIGIN, "https://chatgpt.com", "https://claude.ai"])
    app = create_server().streamable_http_app(stateless_http=True, json_response=True,
                                              transport_security=security, max_request_body_size=65_536)
    app.router.routes.extend(routes(grants, transport))
    app.add_middleware(FeedKeyAuth, grants=grants, transport=transport)
    app.add_middleware(RequestBodyLimitMiddleware, max_body_size=65_536)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=[FEED_HOST], www_redirect=False)
    return app
