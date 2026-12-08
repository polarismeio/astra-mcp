import os
import subprocess
import sys
import unittest
from pathlib import Path

import httpx
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from astra_mcp.server import FEED_URL, create_server

POST = {
    "id": "234", "text": "Hiring a backend engineer", "author_username": "example",
    "posted_at": "2026-11-13T12:00:00Z", "post_url": "https://x.com/example/status/234",
    "roles": ["backend"], "score": 81, "hiring_source": "direct-hiring", "short_links": {},
}


class FeedTools(unittest.IsolatedAsyncioTestCase):
    async def test_filters_and_paging_use_only_the_feed(self):
        requests = []

        def feed(request):
            self.assertEqual(request.method, "GET")
            self.assertEqual(str(request.url.copy_with(query=None)), FEED_URL)
            self.assertEqual(request.headers["Authorization"], "Bearer fixture")
            requests.append(dict(request.url.params))
            if "cursor" in request.url.params:
                return httpx.Response(200, json={"posts": [], "next_cursor": None})
            return httpx.Response(200, json={"posts": [POST], "next_cursor": "page-2"})

        args = {"qualification": "all", "role": "ai/ml", "query": "A&B", "limit": 1,
                "posted_from": "2026-11-12", "posted_to": "2026-11-13"}
        async with httpx.AsyncClient(transport=httpx.MockTransport(feed), headers={"Authorization": "Bearer fixture"}) as upstream:
            async with Client(create_server(upstream)) as client:
                first = await client.call_tool("search_posts", args)
                self.assertFalse(first.is_error)
                self.assertEqual(first.structured_content, {"posts": [POST], "next_cursor": "page-2"})
                second = await client.call_tool("search_posts", {**args, "cursor": first.structured_content["next_cursor"]})
                self.assertEqual(second.structured_content, {"posts": [], "next_cursor": None})
        expected = {**args, "limit": "1"}
        self.assertEqual(requests, [expected, {**expected, "cursor": "page-2"}])

    async def test_validation_and_upstream_failures(self):
        requests = []
        responses = iter([httpx.Response(401, text="secret upstream detail"),
                          httpx.Response(302, headers={"Location": "https://outside.invalid/"}),
                          httpx.Response(200, json={"unexpected": 1})])

        def feed(request):
            requests.append(request)
            return next(responses)

        async with httpx.AsyncClient(transport=httpx.MockTransport(feed)) as upstream:
            async with Client(create_server(upstream)) as client:
                for args in ({"limit": 21}, {"role": "invalid"}, {"posted_from": "2026-11-13", "posted_to": "2026-11-12"}):
                    self.assertTrue((await client.call_tool("search_posts", args)).is_error)
                self.assertEqual(requests, [])
                for message in ("ASTRA_FEED_API_KEY", "302", "unexpected feed response"):
                    result = await client.call_tool("search_posts", {})
                    self.assertTrue(result.is_error)
                    self.assertIn(message, result.content[0].text)
                    self.assertNotIn("secret upstream detail", result.content[0].text)
        self.assertEqual(len(requests), 3)
        self.assertEqual(dict(requests[0].url.params), {"qualification": "qualified", "limit": "20"})
        self.assertTrue(all(r.url.host == "134.209.211.194" for r in requests))

    async def test_installed_stdio_command_lists_one_read_only_tool(self):
        entrypoint = str(Path(sys.executable).with_name("astra-mcp" + (".exe" if os.name == "nt" else "")))
        async with Client(StdioServerParameters(command=entrypoint, env={"ASTRA_FEED_API_KEY": "fixture"})) as client:
            tools = (await client.list_tools()).tools
            self.assertEqual([t.name for t in tools], ["search_posts"])
            self.assertTrue(tools[0].annotations.read_only_hint)
            self.assertIn("next_cursor", tools[0].output_schema["properties"])
        env = os.environ.copy()
        env.pop("ASTRA_FEED_API_KEY", None)
        result = subprocess.run([entrypoint], env=env, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Set ASTRA_FEED_API_KEY", result.stderr)
        self.assertEqual(result.stdout, "")
