"""Redeem consent from Astra and verify its account-scoped feed credential."""
import re

import httpx
from starlette.exceptions import HTTPException

from .server import FEED_URL

API = FEED_URL.rsplit("/", 1)[0] + "/mcp"
ACCOUNT_ID = re.compile(r"[0-9a-f]{32}")
CREDENTIAL = re.compile(r"astra_mcp_[A-Za-z0-9_-]{43}")
TICKET = re.compile(r"astra_ticket_[A-Za-z0-9_-]{43}")


async def account_request(transport, method, path, credential, **kwargs):
    async with httpx.AsyncClient(transport=transport, trust_env=False, timeout=10,
                                 headers={"Authorization": f"Bearer {credential}"}) as http:
        try:
            response = await http.request(method, API + path, **kwargs)
        except httpx.RequestError:
            raise HTTPException(503, "Astra account access is temporarily unavailable.") from None
    if response.status_code in (401, 403):
        return None
    if response.status_code not in (200, 204):
        raise HTTPException(503, "Astra account access is temporarily unavailable.")
    if response.status_code == 204:
        return {}
    try:
        payload = response.json()
    except ValueError:
        payload = None
    if not isinstance(payload, dict) or not ACCOUNT_ID.fullmatch(str(payload.get("account_id", ""))):
        raise HTTPException(503, "Invalid response from Astra account authorization.")
    return payload


async def active(transport, account_id, credential):
    result = await account_request(transport, "GET", "/access", credential)
    return bool(result and result["account_id"] == account_id)
