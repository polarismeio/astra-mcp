"""First-party OAuth grants for the read-only Astra MCP resource."""
import asyncio
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from collections import OrderedDict
from contextlib import closing, contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
import httpx

from cryptography.fernet import Fernet, InvalidToken
from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError, RefreshToken,
    RegistrationError, TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .server import FEED_URL

ORIGIN = FEED_URL.split("/api/")[0]
RESOURCE = ORIGIN + "/mcp"
ISSUER = ORIGIN + "/mcp-oauth"
RESOURCE_METADATA = ORIGIN + "/.well-known/oauth-protected-resource/mcp"
READ = "feed:read"
SCOPES = [READ, "offline_access"]
CHATGPT_CLIENT = "https://chatgpt.com/oauth/client.json"
CHATGPT_REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
CHATGPT_CONNECTION_CLIENT = re.compile(r"https://chatgpt\.com/oauth/([A-Za-z0-9_-]{1,180})/client\.json")
CALLBACK = re.compile(r"https://chatgpt\.com/(?:connector_platform_oauth_redirect|connector/oauth/[A-Za-z0-9_-]{1,180})")
FEED_KEY = re.compile(r"astra_feed_[A-Za-z0-9_-]{43}")
ACCESS_SECONDS = 3600
GRANT_SECONDS = 30 * 86400


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def open_cipher(directory: Path) -> Fernet:
    key_path = directory / "oauth.key"
    if not key_path.exists():
        # Publish a complete mode-0600 key, including when two workers start together.
        with NamedTemporaryFile(dir=directory) as candidate:
            candidate.write(Fernet.generate_key())
            candidate.flush()
            try:
                os.link(candidate.name, key_path)
            except FileExistsError:
                pass
    return Fernet(key_path.read_bytes())


class Grants:
    def __init__(self, directory: Path):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.cipher = open_cipher(directory)
        self.database = directory / "oauth.sqlite"
        self.metadata_slots = asyncio.Semaphore(4)
        self.client_cache: OrderedDict[str, tuple[float, OAuthClientInformationFull | None]] = OrderedDict()
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, metadata BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS grants (
                    id TEXT PRIMARY KEY, client TEXT NOT NULL, feed_key BLOB NOT NULL,
                    refresh_hash TEXT, expires INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS grant_expiry ON grants(expires);
            """)

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    def seal(self, kind, **fields):
        data = json.dumps({"kind": kind, "aud": RESOURCE, **fields}).encode()
        return self.cipher.encrypt(data).decode()

    def unpack(self, kind, value, ttl):
        if not value or len(value) > 16384 or not value.isascii():
            return None
        try:
            data = json.loads(self.cipher.decrypt(value.encode(), ttl=ttl))
        except InvalidToken:
            return None
        return data if data["kind"] == kind and data["aud"] == RESOURCE else None

    async def register_client(self, client):
        if not client.redirect_uris or len(client.redirect_uris) != 1 or not CALLBACK.fullmatch(str(client.redirect_uris[0])):
            raise RegistrationError("invalid_redirect_uri", "Use the exact ChatGPT OAuth callback.")
        if client.token_endpoint_auth_method not in ("client_secret_post", "none"):
            raise RegistrationError("invalid_client_metadata", "Use client_secret_post or none.")
        if set(client.grant_types) - {"authorization_code", "refresh_token"}:
            raise RegistrationError("invalid_client_metadata", "Unsupported grant type.")
        with self.connection() as db:
            db.execute("INSERT INTO clients VALUES (?,?)", (client.client_id, self.cipher.encrypt(client.model_dump_json().encode())))

    async def get_client(self, client_id):
        if client_id == CHATGPT_CLIENT:
            return await self.published_chatgpt_client(CHATGPT_CLIENT, CHATGPT_REDIRECT)
        connection = CHATGPT_CONNECTION_CLIENT.fullmatch(client_id)
        if connection:
            callback_id = connection[1]
            return await self.published_chatgpt_client(
                f"https://chatgpt.com/oauth/{callback_id}/client.json",
                f"https://chatgpt.com/connector/oauth/{callback_id}",
            )
        with self.connection() as db:
            row = db.execute("SELECT metadata FROM clients WHERE id=?", (client_id,)).fetchone()
        if row:
            return OAuthClientInformationFull.model_validate_json(self.cipher.decrypt(row["metadata"]))

    async def published_chatgpt_client(self, document_url, callback):
        cached = self.client_cache.get(document_url)
        if cached and time.monotonic() < cached[0]:
            self.client_cache.move_to_end(document_url)
            return cached[1]
        if self.metadata_slots.locked():
            return None
        async with self.metadata_slots:
            # Both URLs come from the fixed ChatGPT host and the same validated callback ID.
            # Each client may redirect only to the exact callback verified in its own document.
            client = None
            try:
                async with httpx.AsyncClient(timeout=5, trust_env=False, follow_redirects=False) as http:
                    response = await http.get(document_url)
                    response.raise_for_status()
                    metadata = response.json()
            except (httpx.HTTPError, ValueError):
                metadata = None
            if isinstance(metadata, dict) and metadata.get("client_id") == document_url:
                redirects = metadata.get("redirect_uris")
                methods = metadata.get("token_endpoint_auth_methods_supported", [metadata.get("token_endpoint_auth_method")])
                if isinstance(redirects, list) and callback in redirects and isinstance(methods, list) and "none" in methods:
                    client = OAuthClientInformationFull(
                        client_id=document_url, redirect_uris=[callback], client_name="ChatGPT",
                        token_endpoint_auth_method="none", scope=" ".join(SCOPES),
                        response_types=["code"], grant_types=["authorization_code", "refresh_token"],
                    )
            self.client_cache[document_url] = (time.monotonic() + (600 if client else 30), client)
            self.client_cache.move_to_end(document_url)
            if len(self.client_cache) > 128:
                self.client_cache.popitem(last=False)
            return client

    async def authorize(self, client, params: AuthorizationParams):
        if params.resource not in (None, RESOURCE):
            raise AuthorizeError("invalid_target", "This server authorizes only the Astra MCP feed.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "A PKCE S256 challenge is required.")
        scopes = params.scopes or (client.scope or READ).split()
        if READ not in scopes or set(scopes) - set(SCOPES):
            raise AuthorizeError("invalid_scope", "The feed:read scope is required.")
        if len(params.state or "") > 1024:
            raise AuthorizeError("invalid_request", "OAuth state is too long.")
        pending = self.seal("consent", client=client.client_id, scopes=scopes, challenge=params.code_challenge,
                            redirect=str(params.redirect_uri), explicit=params.redirect_uri_provided_explicitly,
                            state=params.state, csrf=secrets.token_urlsafe(24))
        # The HTTP handler moves this opaque handle into a secure first-party cookie.
        return ISSUER + "/consent#" + pending

    def approve(self, pending, key):
        grant = secrets.token_urlsafe(32)
        now = int(time.time())
        with self.connection() as db:
            db.execute("DELETE FROM grants WHERE expires <= ?", (now,))
            db.execute("INSERT INTO grants VALUES (?,?,?,?,?)", (grant, pending["client"],
                       self.cipher.encrypt(key.encode()), None, now + 300))
        return self.seal("code", grant=grant, client=pending["client"], scopes=pending["scopes"],
                         redirect=pending["redirect"], explicit=pending["explicit"], challenge=pending["challenge"], exp=now+300)

    async def load_authorization_code(self, client, authorization_code):
        fields = self.unpack("code", authorization_code, 300)
        if fields and fields["client"] == client.client_id:
            return AuthorizationCode(code=authorization_code, scopes=fields["scopes"], expires_at=fields["exp"],
                                     client_id=fields["client"], code_challenge=fields["challenge"],
                                     redirect_uri=fields["redirect"], redirect_uri_provided_explicitly=fields["explicit"],
                                     resource=RESOURCE, subject=fields["grant"])

    def issue(self, client_id, grant, scopes, previous_refresh=None):
        now = int(time.time())
        fields = {"client": client_id, "grant": grant, "scopes": scopes}
        access = self.seal("access", **fields, exp=now + ACCESS_SECONDS)
        refresh = self.seal("refresh", **fields, exp=now + GRANT_SECONDS)
        with self.connection() as db:
            # NULL is the pre-exchange state. Only one exchange can advance a code or refresh token.
            expected = digest(previous_refresh) if previous_refresh else None
            updated = db.execute("""UPDATE grants SET refresh_hash=?, expires=?
                WHERE id=? AND client=? AND expires>? AND refresh_hash IS ?""",
                (digest(refresh), now + GRANT_SECONDS, grant, client_id, now, expected)).rowcount
            if not updated and previous_refresh:
                # A previously issued and authenticated refresh token was replayed.
                db.execute("DELETE FROM grants WHERE id=? AND client=?", (grant, client_id))
        if not updated:
            raise TokenError("invalid_grant", "This grant has expired or was already exchanged.")
        return OAuthToken(access_token=access, token_type="Bearer", expires_in=ACCESS_SECONDS,
                          refresh_token=refresh, scope=" ".join(scopes))

    async def exchange_authorization_code(self, client, authorization_code):
        return self.issue(client.client_id, authorization_code.subject, authorization_code.scopes)

    async def load_refresh_token(self, client, refresh_token):
        fields = self.unpack("refresh", refresh_token, GRANT_SECONDS)
        if fields and fields["client"] == client.client_id:
            return RefreshToken(token=refresh_token, client_id=client.client_id, scopes=fields["scopes"],
                                expires_at=fields["exp"], resource=RESOURCE, subject=fields["grant"])

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        if READ not in scopes:
            raise TokenError("invalid_scope", "The feed:read scope is required.")
        return self.issue(client.client_id, refresh_token.subject, scopes, refresh_token.token)

    def access(self, token):
        fields = self.unpack("access", token, ACCESS_SECONDS)
        if not fields or READ not in fields["scopes"] or fields["exp"] <= time.time():
            return None
        with self.connection() as db:
            row = db.execute("SELECT feed_key FROM grants WHERE id=? AND client=? AND expires>? AND refresh_hash IS NOT NULL",
                             (fields["grant"], fields["client"], int(time.time()))).fetchone()
        if row:
            return fields, self.cipher.decrypt(row["feed_key"]).decode()

    async def load_access_token(self, token):
        result = self.access(token)
        if result:
            fields, _ = result
            return AccessToken(token=token, client_id=fields["client"], scopes=fields["scopes"],
                               expires_at=fields["exp"], resource=RESOURCE, subject=fields["grant"])

    async def revoke_token(self, token):
        with self.connection() as db:
            db.execute("DELETE FROM grants WHERE id=? AND client=?", (token.subject, token.client_id))
