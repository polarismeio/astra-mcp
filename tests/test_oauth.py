import base64
import hashlib
import json
import re
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import httpx
from mcp.shared.auth import OAuthClientInformationFull

from astra_mcp.oauth import Grants, CHATGPT_CLIENT, ISSUER, ORIGIN, READ, RESOURCE
from astra_mcp.remote import create_app
from test_server import POST

CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"


class ChatGPTOAuth(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.key = "astra_mcp_" + secrets.token_urlsafe(32)
        self.account_id = secrets.token_hex(16)
        self.tickets = {}
        self.calls = []
        self.valid = True

        def feed(request):
            credential = request.headers["authorization"][7:]
            if request.url.path.endswith("/exchange"):
                expected = self.tickets.pop(credential, None)
                verifier = json.loads(request.content)["verifier"]
                if self.valid and expected == hashlib.sha256(verifier.encode()).hexdigest():
                    return httpx.Response(200, json={"account_id": self.account_id, "credential": self.key})
                return httpx.Response(401)
            self.calls.append(request.headers["authorization"])
            if self.valid and credential == self.key:
                if request.url.path.endswith("/access"):
                    if request.method == "DELETE":
                        self.valid = False
                        return httpx.Response(204)
                    return httpx.Response(200, json={"account_id": self.account_id})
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
        start = await self.web.get("/mcp-oauth/authorize", params=self.params)
        self.assertEqual(start.headers["location"], ISSUER + "/consent")
        page = await self.web.get(ISSUER + "/consent")
        self.assertEqual(page.headers["location"], ORIGIN + "/connect/chatgpt")
        details = (await self.web.get(ISSUER + "/consent", headers={"Accept":"application/json"})).json()
        self.challenge = details["challenge"]
        return details["csrf"]

    async def consent(self, csrf, decision="allow"):
        ticket = "astra_ticket_" + secrets.token_urlsafe(32)
        self.tickets[ticket] = self.challenge
        return await self.web.post("/mcp-oauth/consent", data={"csrf": csrf, "decision": decision, "ticket": ticket},
                                   headers={"Origin": ORIGIN})

    async def test_old_grants_and_raw_feed_keys_cannot_authorize_accounts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            with sqlite3.connect(path / "oauth.sqlite") as db:
                db.execute("CREATE TABLE grants(id TEXT PRIMARY KEY,client TEXT,feed_key BLOB, refresh_hash TEXT,expires INTEGER)")
                db.execute("INSERT INTO grants VALUES('old','client',X'01','hash',9999999999)")
            migrated = Grants(path, self.feed)
            legacy = migrated.seal("access", client="client", grant="old", scopes=[READ], exp=9999999999)
            self.assertIsNone(migrated.access(legacy))
            refresh = migrated.seal("refresh", client="client", grant="old", scopes=[READ], exp=9999999999)
            client = OAuthClientInformationFull(client_id="client", redirect_uris=[CALLBACK])
            self.assertIsNone(await migrated.load_refresh_token(client, refresh))
            with sqlite3.connect(path / "oauth.sqlite") as db:
                self.assertEqual(len(db.execute("PRAGMA table_info(grants)").fetchall()), 5)
        csrf = await self.consent_form()
        response = await self.web.post("/mcp-oauth/consent", data={"csrf":csrf, "decision":"allow",
                                       "key":"astra_feed_" + "A"*43}, headers={"Origin":ORIGIN})
        self.assertEqual(response.status_code, 400)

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

    async def test_chatgpt_browser_can_use_advertised_client_endpoints(self):
        metadata = (await self.web.get("/.well-known/oauth-authorization-server/mcp-oauth")).json()
        origin = "https://chatgpt.com"
        for field in ("registration_endpoint", "token_endpoint", "revocation_endpoint"):
            with self.subTest(endpoint=field):
                url = metadata[field]
                headers = {"Origin": origin, "Access-Control-Request-Method": "POST",
                           "Access-Control-Request-Headers": "content-type,mcp-protocol-version"}
                response = await self.web.options(url, headers=headers)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["access-control-allow-origin"], origin)
                self.assertIn("POST", response.headers["access-control-allow-methods"])
                denied = await self.web.options(url, headers={**headers, "Origin": "https://unrelated.invalid"})
                self.assertNotIn("access-control-allow-origin", denied.headers)
                if field == "registration_endpoint":
                    post = await self.web.post(url, headers={"Origin": origin}, json={
                        "redirect_uris": [CALLBACK], "token_endpoint_auth_method": "none"})
                    self.assertEqual(post.status_code, 201)
                else:
                    post = await self.web.post(url, headers={"Origin": origin}, data={"client_id": "missing"})
                    self.assertGreaterEqual(post.status_code, 400)
                self.assertEqual(post.headers["access-control-allow-origin"], origin)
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
                refresh = dict(self.credentials, grant_type="refresh_token", resource=RESOURCE,
                               refresh_token=token.json()["refresh_token"])
                self.assertEqual((await self.web.post(metadata["token_endpoint"], data=refresh)).json()["error"], "invalid_grant")
                self.valid = True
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
        await self.check_published_client(CHATGPT_CLIENT, CALLBACK)

    async def test_connection_specific_client_and_revocation(self):
        await self.check_published_client("https://chatgpt.com/oauth/sample-Ab_7/client.json",
                                          "https://chatgpt.com/connector/oauth/sample-Ab_7")

    async def check_published_client(self, client_id, redirect):
        self.params.update(client_id=client_id, redirect_uri=redirect)
        document = httpx.Response(200, request=httpx.Request("GET", client_id), json={
            "client_id": client_id, "redirect_uris": [redirect],
            "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        })
        original_get = httpx.AsyncClient.get

        async def get(client, url, **kwargs):
            if url == client_id:
                return document
            return await original_get(client, url, **kwargs)

        with patch.object(httpx.AsyncClient, "get", get):
            csrf = await self.consent_form()
        callback = await self.consent(csrf)
        self.assertEqual(callback.headers["location"].split("?")[0], redirect)
        code = parse_qs(urlsplit(callback.headers["location"]).query)["code"][0]
        data = {**self.exchange, "code": code, "client_id": client_id, "redirect_uri": redirect}
        del data["client_secret"]
        exchanged = await self.web.post("/mcp-oauth/token", data=data)
        self.assertEqual(exchanged.status_code, 200, exchanged.text)
        refresh = exchanged.json()["refresh_token"]
        revoked = await self.web.post("/mcp-oauth/revoke", data={"client_id": client_id, "token": refresh})
        self.assertEqual(revoked.status_code, 200)
        retry = await self.web.post("/mcp-oauth/token", data={"client_id": client_id,
                                    "refresh_token": refresh, "grant_type": "refresh_token"})
        self.assertEqual(retry.json()["error"], "invalid_grant")

    async def test_clients_are_bound_to_their_own_published_callbacks(self):
        original_get = httpx.AsyncClient.get
        lookups = []
        first = "https://chatgpt.com/oauth/example-A/client.json"
        second = "https://chatgpt.com/oauth/example-B/client.json"
        callback_a = "https://chatgpt.com/connector/oauth/example-A"
        callback_b = "https://chatgpt.com/connector/oauth/example-B"

        async def get(client, url, **kwargs):
            if url in (first, second):
                lookups.append(url)
                # The second document incorrectly lists the first client's callback.
                return httpx.Response(200, request=httpx.Request("GET", url), json={
                    "client_id": url, "redirect_uris": [callback_a], "token_endpoint_auth_method": "none",
                })
            return await original_get(client, url, **kwargs)

        with patch.object(httpx.AsyncClient, "get", get):
            for client_id, redirect, status in ((first, callback_a, 302), (first, callback_b, 400),
                                                (second, callback_b, 400), (first, callback_a, 302)):
                response = await self.web.get("/mcp-oauth/authorize",
                                              params={**self.params, "client_id": client_id, "redirect_uri": redirect})
                self.assertEqual(response.status_code, status)
        self.assertEqual(lookups, [first, second])
