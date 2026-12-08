"""Read Astra's cached hiring feed over MCP."""
import asyncio
import os
from datetime import date
from typing import Annotated, Literal

import httpx
from mcp import types
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, Field, ValidationError

FEED_URL = "https://134.209.211.194/api/v1/posts"
Role = Literal["agentic", "founding", "fullstack", "backend", "frontend", "swe", "ai/ml"]


class Post(BaseModel):
    id: str
    text: str
    author_username: str | None
    posted_at: str | None
    post_url: str
    roles: list[str]
    score: int
    hiring_source: str
    short_links: dict[str, str]


class Page(BaseModel):
    posts: list[Post]
    next_cursor: str | None


def create_server(client: httpx.AsyncClient | None = None) -> MCPServer:
    server = MCPServer("astra-mcp", title="Astra hiring feed", instructions="Search hiring posts already stored in Astra.", log_level="WARNING")

    @server.tool(title="Search stored hiring posts",
                 meta={"securitySchemes": [{"type": "oauth2", "scopes": ["feed:read"]}]} if client is None else None,
                 annotations=types.ToolAnnotations(read_only_hint=True, idempotent_hint=True,
                                                  destructive_hint=False, open_world_hint=False))
    async def search_posts(
        ctx: Context,
        qualification: Literal["qualified", "all"] = "qualified",
        role: Role | None = None,
        query: Annotated[str | None, Field(max_length=200, description="Words in post text or an author's name or handle.")] = None,
        posted_from: Annotated[date | None, Field(description="First publication date, inclusive (UTC).")] = None,
        posted_to: Annotated[date | None, Field(description="Last publication date, inclusive (UTC).")] = None,
        limit: Annotated[int, Field(ge=1, le=20)] = 20,
        cursor: Annotated[str | None, Field(min_length=1, max_length=512)] = None,
    ) -> Page:
        """Read one page of stored hiring posts, newest first, with their original X links.
        Pass next_cursor with the same filters for another page. A null next_cursor ends the search.
        """
        if posted_from and posted_to and posted_from > posted_to:
            raise ToolError("posted_from must be on or before posted_to.")
        params = {"qualification": qualification, "limit": str(limit)}
        if role:
            params["role"] = role
        if query:
            params["query"] = query
        if posted_from:
            params["posted_from"] = posted_from.isoformat()
        if posted_to:
            params["posted_to"] = posted_to.isoformat()
        if cursor:
            params["cursor"] = cursor

        try:
            # Stdio supplies a local client. HTTP middleware supplies one for this request only.
            feed = client if client is not None else ctx.request_context.request.state.feed_client
            response = await feed.get(FEED_URL, params=params, follow_redirects=False)
        except httpx.TimeoutException:
            raise ToolError("The Astra feed request timed out. Try again.") from None
        except httpx.RequestError:
            raise ToolError("Could not connect to the Astra feed.") from None
        if response.status_code in (401, 403):
            raise ToolError("Astra denied access. Check your connector's feed key or the local ASTRA_FEED_API_KEY.")
        if response.status_code == 422:
            raise ToolError("Astra rejected the filters or cursor. Check the filters or start a new page sequence.")
        if response.status_code != 200:
            raise ToolError(f"Astra returned HTTP {response.status_code}.")
        try:
            return Page.model_validate_json(response.content)
        except ValidationError:
            raise ToolError("Astra returned an unexpected feed response.") from None

    return server


async def serve(api_key: str) -> None:
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {api_key}"}, timeout=20) as client:
        await create_server(client).run_stdio_async()


def main() -> None:
    key = os.environ.get("ASTRA_FEED_API_KEY", "").strip()
    if not key:
        raise SystemExit("Set ASTRA_FEED_API_KEY to a read-only key from Astra's API keys page.")
    asyncio.run(serve(key))
