"""HTTP discovery, browser consent and SDK-backed OAuth endpoints."""
import hmac

import httpx
from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.provider import construct_redirect_uri
from mcp.server.auth.routes import build_metadata, cors_middleware, create_protected_resource_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from pydantic import AnyHttpUrl
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from .oauth import FEED_KEY, ISSUER, ORIGIN, READ, RESOURCE, SCOPES, Grants
from .server import FEED_URL

COOKIE = "__Host-astra-mcp-consent"
CONSENT = ISSUER + "/consent"
BROWSER_HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY",
                   "X-Content-Type-Options": "nosniff",
                   "Content-Security-Policy": "default-src 'none'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'"}


async def feed_status(client):
    try:
        return (await client.get(FEED_URL, params={"qualification": "all", "limit": 1}, follow_redirects=False)).status_code
    except httpx.RequestError:
        return 503


def routes(grants: Grants, transport):
    clients = ClientRegistrationOptions(enabled=True, valid_scopes=SCOPES, default_scopes=[READ])
    revocation = RevocationOptions(enabled=True)
    auth = ClientAuthenticator(grants)
    metadata = build_metadata(AnyHttpUrl(ISSUER), None, clients, revocation).model_dump(mode="json", exclude_none=True)
    metadata.update(authorization_response_iss_parameter_supported=True, client_id_metadata_document_supported=True,
                    token_endpoint_auth_methods_supported=["client_secret_post", "none"],
                    revocation_endpoint_auth_methods_supported=["client_secret_post", "none"])

    async def discovery(request):
        return JSONResponse(metadata)

    async def authorize(request):
        response = await AuthorizationHandler(grants).handle(request)
        location = response.headers.get("location", "")
        if location.startswith(CONSENT + "#"):
            response.headers["location"] = CONSENT
            response.set_cookie(COOKIE, location.split("#", 1)[1], max_age=600, path="/",
                                httponly=True, secure=True, samesite="lax")
        elif location:
            # The SDK has already compared this callback to the registered redirect URI.
            response.headers["location"] = construct_redirect_uri(location, iss=ISSUER)
        response.headers.update(BROWSER_HEADERS)
        return response

    async def consent(request: Request):
        pending = grants.unpack("consent", request.cookies.get(COOKIE), 600)
        if not pending:
            return HTMLResponse("This authorization expired. Reconnect Astra in ChatGPT.", 400, BROWSER_HEADERS)
        if request.method == "GET":
            return HTMLResponse(f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect ChatGPT to Astra</title>
<main><h1>Connect ChatGPT to Astra</h1>
<p>Allow ChatGPT to search stored hiring posts and read their text, authors and links.
This connection can keep reading until you revoke its feed key.</p>
<form method="post" action="/mcp-oauth/consent"><input type="hidden" name="csrf" value="{pending['csrf']}">
<label>Astra read-only feed key <input name="key" type="password" autocomplete="off" maxlength="54"></label>
<button name="decision" value="allow">Allow feed access</button>
<button name="decision" value="deny">Cancel</button></form>
<p>You can create or revoke a dedicated key in <a href="/admin/api-keys" target="_blank" rel="noreferrer">Astra API keys</a>.</p></main></html>""",
                                headers=BROWSER_HEADERS)
        form = await request.form()
        csrf = str(form.get("csrf", ""))
        if request.headers.get("origin") != ORIGIN or not csrf.isascii() or not hmac.compare_digest(csrf, pending["csrf"]):
            return HTMLResponse("Reopen the authorization page in ChatGPT.", 403, BROWSER_HEADERS)
        if form.get("decision") == "deny":
            outcome = {"error": "access_denied"}
        elif form.get("decision") == "allow":
            key = str(form.get("key", "")).strip()
            if not FEED_KEY.fullmatch(key):
                return HTMLResponse("Enter a read-only Astra feed key. Go back to retry.", 400, BROWSER_HEADERS)
            async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=10,
                                         headers={"Authorization": f"Bearer {key}"}) as feed:
                status = await feed_status(feed)
            if status in (401, 403):
                return HTMLResponse("Astra declined this feed key. Go back to retry.", 401, BROWSER_HEADERS)
            if status != 200:
                return HTMLResponse("The Astra feed is temporarily unavailable.", 503, BROWSER_HEADERS)
            outcome = {"code": grants.approve(pending, key)}
        else:
            return HTMLResponse("Choose Allow or Cancel.", 400, BROWSER_HEADERS)
        target = construct_redirect_uri(pending["redirect"], state=pending["state"], iss=ISSUER, **outcome)
        response = RedirectResponse(target, 303, BROWSER_HEADERS)
        response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")
        return response

    async def token(request):
        form = await request.form()
        if form.getlist("resource") not in ([], [RESOURCE]):
            return JSONResponse({"error": "invalid_target"}, status_code=400, headers={"Cache-Control": "no-store"})
        return await TokenHandler(grants, auth).handle(request)

    async def revoke(request):
        # Public PKCE clients omit the client_secret parameter.
        try:
            client = await auth.authenticate_request(request)
        except AuthenticationError:
            return JSONResponse({"error": "invalid_client"}, 401)
        form = await request.form()
        value = str(form.get("token", ""))
        if not value:
            return JSONResponse({"error": "invalid_request"}, 400)
        grant = await grants.load_refresh_token(client, value) or await grants.load_access_token(value)
        if grant and grant.client_id == client.client_id:
            await grants.revoke_token(grant)
        return Response(status_code=200, headers={"Cache-Control": "no-store"})

    resource_route, = create_protected_resource_routes(AnyHttpUrl(RESOURCE), [AnyHttpUrl(ISSUER)], [READ], "Astra hiring feed")
    methods = ["GET", "HEAD", "OPTIONS"]
    public_discovery = cors_middleware(discovery, methods)
    return [
        resource_route,
        Route("/.well-known/oauth-protected-resource", resource_route.endpoint, methods=methods),
        Route("/.well-known/oauth-authorization-server", public_discovery, methods=methods),
        Route("/.well-known/oauth-authorization-server/mcp-oauth", public_discovery, methods=methods),
        Route("/mcp-oauth/.well-known/oauth-authorization-server", public_discovery, methods=methods),
        Route("/mcp-oauth/authorize", authorize, methods=["GET", "POST"]),
        Route("/mcp-oauth/register", RegistrationHandler(grants, clients).handle, methods=["POST"]),
        Route("/mcp-oauth/token", token, methods=["POST"]),
        Route("/mcp-oauth/revoke", revoke, methods=["POST"]),
        Route("/mcp-oauth/consent", consent, methods=["GET", "POST"]),
    ]
