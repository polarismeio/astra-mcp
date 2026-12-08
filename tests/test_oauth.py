import base64
import hashlib
import re
import secrets
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import httpx

from astra_mcp.oauth import CHATGPT_CLIENT, ISSUER, ORIGIN, READ, RESOURCE
from astra_mcp.remote import create_app
from test_server import POST

CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"


class ChatGPTOAuth(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.key = "astra_feed_" + secrets.token_urlsafe(32)
        self.calls = []
        self.valid = True

        def feed(request):
            self.calls.append(request.headers["authorization"])
            if self.valid and request.headers["authorization"] == "Bearer " + self.key:
                return httpx.Response(200, json={"posts": [POST], "next_cursor": None})
            return httpx.Response(401)

        self.feed = httpx.MockTransport(feed)
        self.app = create_app(self.feed, self.directory)
        self.web = httpx.AsyncClient(base_url=ORIGIN, transport=httpx.ASGITransport(app=self.app))
        self.addAsyncCleanup(self.web.aclose)
        client = await self.web.post("/mcp-oauth/register", json={
            "redirect_uris": [CALLBACK], "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "client_secret_post",
        })
        self.assertEqual(client.status_code, 201, client.text)
        self.credentials = {k: client.json()[k] for k in ("client_id", "client_secret")}
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        self.params = dict(client_id=self.credentials["client_id"], redirect_uri=CALLBACK, scope=READ,
                           resource=RESOURCE, response_type="code", code_challenge=challenge,
                           code_challenge_method="S256", state="fixture-state")
        self.exchange = dict(self.credentials, grant_type="authorization_code", resource=RESOURCE,
                             redirect_uri=CALLBACK, code_verifier=verifier)

    async def consent_form(self):
        page = await self.web.get("/mcp-oauth/authorize", params=self.params, follow_redirects=True)
        self.assertEqual(page.status_code, 200, page.text)
        self.assertEqual(str(page.url), ISSUER + "/consent")
        return re.search(r'name="csrf" value="([^"]+)"', page.text)[1]

    async def consent(self, csrf, decision="allow"):
        return await self.web.post("/mcp-oauth/consent", data={"csrf": csrf, "decision": decision, "key": self.key},
                                   headers={"Origin": ORIGIN})

    async def test_discovery_from_chatgpt_web_and_root_fallbacks(self):
        origin = "https://chatgpt.com"
        preflight = await self.web.options("/mcp", headers={
            "Origin": origin, "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type,mcp-protocol-version",
        })
        self.assertEqual(preflight.status_code, 200)
        self.assertEqual(preflight.headers["access-control-allow-origin"], origin)
        probe = await self.web.post("/mcp", json={}, headers={"Origin": origin})
        self.assertEqual(probe.status_code, 401)
        self.assertEqual(probe.headers["access-control-allow-origin"], origin)
        self.assertIn("www-authenticate", probe.headers["access-control-expose-headers"].lower())
        untrusted = await self.web.post("/mcp", json={}, headers={"Origin": "https://unrelated.invalid"})
        self.assertNotIn("access-control-allow-origin", untrusted.headers)
        for root, variants in (
            ("/.well-known/oauth-protected-resource", ["/.well-known/oauth-protected-resource/mcp"]),
            ("/.well-known/oauth-authorization-server", ["/.well-known/oauth-authorization-server/mcp-oauth",
                                                         "/mcp-oauth/.well-known/oauth-authorization-server"]),
        ):
            fallback = await self.web.get(root, headers={"Origin": origin})
            self.assertEqual(fallback.status_code, 200)
            self.assertEqual(fallback.headers["access-control-allow-origin"], "*")
            for path in variants:
                canonical = await self.web.get(path, headers={"Origin": origin})
                self.assertEqual(canonical.json(), fallback.json())
                self.assertEqual(canonical.headers["access-control-allow-origin"], "*")
        self.assertEqual(self.calls, [])

    async def test_discovery_consent_feed_and_rotation(self):
        async with self.app.router.lifespan_context(self.app):
            challenge = await self.web.post("/mcp", json={})
            self.assertEqual(challenge.status_code, 401)
            resource = (await self.web.get(re.search('resource_metadata="([^"]+)"', challenge.headers["www-authenticate"])[1])).json()
            self.assertEqual(resource["resource"], RESOURCE)
            self.assertEqual(resource["authorization_servers"], [ISSUER])
            metadata = (await self.web.get("/.well-known/oauth-authorization-server/mcp-oauth")).json()
            self.assertEqual(metadata["issuer"], ISSUER)
            self.assertIn("S256", metadata["code_challenge_methods_supported"])
            self.assertTrue(metadata["authorization_response_iss_parameter_supported"])
            response = await self.consent(await self.consent_form())
            self.assertEqual(response.status_code, 303)
            redirect = response.headers["location"]
            self.assertEqual(redirect.split("?")[0], CALLBACK)
            params = parse_qs(urlsplit(redirect).query)
            self.assertEqual((params["iss"], params["state"]), ([ISSUER], ["fixture-state"]))
            self.exchange["code"] = params["code"][0]
            for invalid in ({"resource": ORIGIN + "/other"}, {"code_verifier": "incorrect"},
                            {"client_secret": "incorrect"}, {"redirect_uri": ORIGIN + "/other"}):
                res = await self.web.post("/mcp-oauth/token", data={**self.exchange, **invalid})
                self.assertIn("error", res.json())
            token = await self.web.post(metadata["token_endpoint"], data=self.exchange)
            self.assertEqual(token.status_code, 200, token.text)
            self.assertNotIn(self.key, token.text + redirect)
            self.assertEqual((await self.web.post("/mcp-oauth/token", data=self.exchange)).status_code, 400)
            # Tokens and upstream credentials survive process restarts.
            resumed = create_app(self.feed, self.directory)
            async with resumed.router.lifespan_context(resumed), httpx.AsyncClient(
                base_url=ORIGIN, transport=httpx.ASGITransport(app=resumed),
                headers={"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-11-25",
                         "Authorization": "Bearer " + token.json()["access_token"]},
            ) as chat:
                async def rpc(method, params=None):
                    return await chat.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
                init = await rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
                                                "clientInfo": {"name": "fixture", "version": "1"}})
                self.assertIn("tools", init.json()["result"]["capabilities"])
                tools = (await rpc("tools/list")).json()["result"]["tools"]
                self.assertEqual(tools[0]["_meta"]["securitySchemes"][0]["scopes"], [READ])
                result = await rpc("tools/call", {"name": "search_posts", "arguments": {"limit": 1}})
                self.assertEqual(result.json()["result"]["structuredContent"]["posts"][0]["id"], POST["id"])
                self.valid = False
                self.assertEqual((await rpc("tools/list")).status_code, 401)
                self.valid = True
                refresh = dict(self.credentials, grant_type="refresh_token", resource=RESOURCE,
                               refresh_token=token.json()["refresh_token"])
                rotated = await self.web.post(metadata["token_endpoint"], data=refresh)
                self.assertEqual(rotated.status_code, 200)
                chat.headers["Authorization"] = "Bearer " + rotated.json()["access_token"]
                self.assertEqual((await rpc("tools/list")).status_code, 200)
                self.assertEqual((await self.web.post(metadata["token_endpoint"], data=refresh)).status_code, 400)
                self.assertEqual((await rpc("tools/list")).status_code, 401)
            self.assertTrue(all(value == "Bearer " + self.key for value in self.calls))
            self.assertNotIn(self.key.encode(), (self.directory / "oauth.sqlite").read_bytes())

    async def test_callback_and_browser_binding(self):
        invalid = await self.web.post("/mcp-oauth/register", json={"redirect_uris": ["https://elsewhere.invalid/cb"]})
        self.assertEqual(invalid.status_code, 400)
        bad = await self.web.get("/mcp-oauth/authorize", params={**self.params, "resource": ORIGIN + "/other"})
        self.assertIn("iss", parse_qs(urlsplit(bad.headers["location"]).query))
        csrf = await self.consent_form()
        self.assertEqual((await self.consent("invalid")).status_code, 403)
        origin = await self.web.post("/mcp-oauth/consent", data={"key": self.key, "csrf": csrf, "decision": "allow"},
                                     headers={"Origin": "https://elsewhere.invalid"})
        self.assertEqual(origin.status_code, 403)
        denied = await self.consent(csrf, "deny")
        self.assertIn("access_denied", denied.headers["location"])
        self.assertEqual((await self.consent(csrf)).status_code, 400)
        self.assertEqual(self.calls, [])

    async def test_published_chatgpt_client_and_revocation(self):
        self.params["client_id"] = CHATGPT_CLIENT
        document = httpx.Response(200, request=httpx.Request("GET", CHATGPT_CLIENT), json={
            "client_id": CHATGPT_CLIENT, "redirect_uris": [CALLBACK],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        })
        original_get = httpx.AsyncClient.get

        async def get(client, url, **kwargs):
            if url == CHATGPT_CLIENT:
                return document
            return await original_get(client, url, **kwargs)

        with patch.object(httpx.AsyncClient, "get", get):
            csrf = await self.consent_form()
        callback = await self.consent(csrf)
        code = parse_qs(urlsplit(callback.headers["location"]).query)["code"][0]
        data = {**self.exchange, "code": code, "client_id": CHATGPT_CLIENT}
        del data["client_secret"]
        exchanged = await self.web.post("/mcp-oauth/token", data=data)
        self.assertEqual(exchanged.status_code, 200, exchanged.text)
        refresh = exchanged.json()["refresh_token"]
        revoked = await self.web.post("/mcp-oauth/revoke", data={"client_id": CHATGPT_CLIENT, "token": refresh})
        self.assertEqual(revoked.status_code, 200)
        retry = await self.web.post("/mcp-oauth/token", data={"client_id": CHATGPT_CLIENT,
                                    "refresh_token": refresh, "grant_type": "refresh_token"})
        self.assertEqual(retry.json()["error"], "invalid_grant")
