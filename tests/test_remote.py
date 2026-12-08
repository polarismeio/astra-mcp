import asyncio
import unittest
from contextlib import asynccontextmanager
from tempfile import TemporaryDirectory
from pathlib import Path

import httpx
import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from astra_mcp.remote import FEED_HOST, create_app
from astra_mcp.server import FEED_URL
from test_server import POST


class RemoteConnector(unittest.IsolatedAsyncioTestCase):
    @asynccontextmanager
    async def connector(self):
        self.alice = "Bearer astra_feed_" + "A" * 43
        self.bob = "Bearer astra_feed_" + "B" * 43
        self.keys = {self.alice: "alice", self.bob: "bob"}
        self.requests = []
        self.status = 200

        async def feed(request):
            self.assertEqual(str(request.url.copy_with(query=None)), FEED_URL)
            self.assertEqual(request.method, "GET")
            auth = request.headers["authorization"]
            self.requests.append(auth)
            await asyncio.sleep(0)
            if auth not in self.keys:
                return httpx.Response(401)
            return httpx.Response(self.status, json={"posts": [{**POST, "author_username": self.keys[auth]}],
                                                     "next_cursor": None})

        state = TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.state_dir = Path(state.name)
        app = create_app(httpx.MockTransport(feed), self.state_dir)
        async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=f"https://{FEED_HOST}",
            headers={"Accept": "application/json, text/event-stream"},
        ) as self.client:
            yield app

    async def test_sdk_discovers_and_calls_over_streamable_http(self):
        async with self.connector() as app, httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app), headers={"Authorization": self.alice},
        ) as http:
            transport = streamable_http_client(f"https://{FEED_HOST}/mcp", http_client=http)
            async with Client(transport) as client:
                tools = await client.list_tools()
                self.assertEqual([tool.name for tool in tools.tools], ["search_posts"])
                result = await client.call_tool("search_posts", {"limit": 1})
                self.assertFalse(result.is_error, result.content)
                self.assertEqual(result.structured_content["posts"][0]["id"], POST["id"])

    async def rpc(self, method, token=None, params=None, **headers):
        if token:
            headers["Authorization"] = token
        return await self.client.post("/mcp", json={"jsonrpc": "2.0", "id": 7, "method": method,
                                      "params": params or {}}, headers={"MCP-Protocol-Version": "2025-11-25", **headers})

    async def test_initialize_list_call_and_revoke(self):
        async with self.connector():
            init = await self.rpc("initialize", self.alice, {"protocolVersion": "2025-11-25", "capabilities": {},
                                                           "clientInfo": {"name": "connector-test", "version": "1"}})
            self.assertEqual(init.status_code, 200, init.text)
            self.assertEqual(init.json()["result"]["protocolVersion"], "2025-11-25")
            self.assertIn("tools", init.json()["result"]["capabilities"])
            ack = await self.client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                                         headers={"Authorization": self.alice, "MCP-Protocol-Version": "2025-11-25"})
            self.assertEqual(ack.status_code, 202, ack.text)
            listing = await self.rpc("tools/list", self.alice)
            tool, = listing.json()["result"]["tools"]
            self.assertEqual(tool["name"], "search_posts")
            self.assertNotIn("ctx", tool["inputSchema"]["properties"])
            self.assertTrue(tool["annotations"]["readOnlyHint"])

            async def read(token):
                res = await self.rpc("tools/call", token, {"name": "search_posts", "arguments": {"role": "backend"}})
                result = res.json()["result"]
                self.assertFalse(result.get("isError"), result)
                return result["structuredContent"]["posts"][0]["author_username"]
            self.assertEqual(await asyncio.gather(read(self.alice), read(self.bob)), ["alice", "bob"])
            del self.keys[self.alice]
            self.assertEqual((await self.rpc("tools/list", self.alice)).status_code, 401)
            self.assertEqual(await read(self.bob), "bob")

    async def test_errors_do_not_expose_feed_or_allow_access(self):
        async with self.connector():
            for key in (None, "Bearer an-unrelated-token"):
                result = await self.rpc("tools/list", key)
                self.assertEqual(result.status_code, 401)
                self.assertIn("Bearer", result.headers["WWW-Authenticate"])
            self.assertEqual(self.requests, [])
            self.assertEqual((await self.rpc("tools/list", self.alice, Origin="https://unrelated.invalid")).status_code, 403)
            self.status = 503
            result = await self.rpc("tools/list", self.alice)
            self.assertEqual(result.status_code, 503)
            self.assertNotIn("posts", result.text)
