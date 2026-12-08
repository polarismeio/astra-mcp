# Astra MCP

Use `search_posts` to find hiring posts already stored in Astra. The server supports local stdio for Codex and Claude Code, and Streamable HTTP for Claude custom web connectors. Searching the stored feed uses zero X credits.

## Connect ChatGPT

In ChatGPT on the web, open **Plugins → + → Add custom MCP server**. Name it **Astra hiring feed**, enter `https://134.209.211.194/mcp`, and select **OAuth**. If prompted for a client registration method, choose **Client ID Metadata Document (CIMD)** or **Dynamic client registration (DCR)**. Leave manual client credentials blank. [OpenAI setup guide](https://developers.openai.com/api/docs/guides/custom-mcp-server)

Open the plugin from ChatGPT and sign in with your existing Astra email and password. Review the account shown and select **Allow feed access**. Each user authorizes separately. Ask **“Use Astra to show one qualified hiring post with its original link.”**

ChatGPT receives tokens scoped to `feed:read`. Searches omit posts the signed-in user has archived. Blocking or deactivating a user immediately revokes their connections. A reactivated user can connect again. Access tokens last one hour and refresh tokens rotate. ChatGPT connections previously approved using a feed key must reconnect once to establish ownership.

If the setup dialog offers manual OAuth settings, use these values.

| Setting | Value |
| --- | --- |
| MCP server URL and resource | `https://134.209.211.194/mcp` |
| Authorization server (issuer) | `https://134.209.211.194/mcp-oauth` |
| Authorization URL | `https://134.209.211.194/mcp-oauth/authorize` |
| Token URL | `https://134.209.211.194/mcp-oauth/token` |
| Scope | `feed:read` |
| ChatGPT published client ID (CIMD) | Use the client metadata URL for the callback shown in ChatGPT. |
| Token endpoint authentication (CIMD) | `none` (public client with PKCE) |
| Client secret (CIMD) | Leave blank |

For a callback of `https://chatgpt.com/connector/oauth/<callback_id>`, the published client ID is `https://chatgpt.com/oauth/<callback_id>/client.json`. Copy the ID exactly, including capitalization. For the shared `https://chatgpt.com/connector_platform_oauth_redirect` callback, use `https://chatgpt.com/oauth/client.json`. Astra checks the exact callback against the matching public client document. [OpenAI callback documentation](https://developers.openai.com/plugins/build/auth)

## Claude custom web connector

Open **Customize → Connectors → Add custom connector** in Claude. Enter **Astra hiring feed** as the name and `https://134.209.211.194/mcp` as the server URL. Select **API key**, choose **Authorization: Bearer**, and paste a read-only key from Astra's API keys page. Claude adds the bearer prefix. If your interface shows **Request headers**, use the same bearer credential there. [Claude custom connector setup](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp)

Enable the connector in a conversation and ask **“Use Astra to show one qualified hiring post and its original link.”** HTTP 401 indicates the server needs a valid Astra feed key. HTTP 405 from an MCP initialization POST indicates the URL routed the request to a handler that does not accept that method.

## Install

Clone the repository and install the locked Python environment with [uv](https://docs.astral.sh/uv/).

```sh
gh repo clone polarismeio/astra-mcp
cd astra-mcp
uv sync --locked
```

The executable is `.venv/bin/astra-mcp` on macOS or Linux and `.venv\Scripts\astra-mcp.exe` on Windows. Use its absolute path in your client configuration.

Create a read-only key in [Astra API keys](https://134.209.211.194/admin/api-keys). Set `ASTRA_FEED_API_KEY` in the environment from which you launch the client. For separate revocation, give Codex and Claude Code their own keys. In Bash, you can enter a key without putting the value in shell history.

```bash
read -rs -p 'Astra feed key: ' ASTRA_FEED_API_KEY
printf '\n'
export ASTRA_FEED_API_KEY
```

## Host the custom connector

Install the locked environment in a release directory and point `/opt/astra-mcp/current` at that release. Install [the systemd unit](ops/astra-mcp.service) and start it. The service listens on loopback port 8176 and stores its SQLite database and encryption key in `/var/lib/astra-mcp`. Preserve both across releases and protect backups. Account grants use a scoped Astra delegation credential. The OAuth and account databases must both persist across releases.

Copy [the MCP locations](ops/astra-mcp-locations.conf) and [proxy settings](ops/astra-mcp-proxy.conf) into the Astra edge proxy’s mounted configuration directory. Declare `limit_req_zone $binary_remote_addr zone=astra_mcp_registration:1m rate=6r/m;` in the Nginx HTTP context and include `/etc/astra-edge/astra-mcp-locations.conf` inside Astra’s HTTPS server. Validate the generated configuration before reloading Nginx.

A credential-free POST to `/mcp` should return HTTP 401 with a `WWW-Authenticate` link to `/.well-known/oauth-protected-resource/mcp`. That document identifies the authorization server at `/mcp-oauth`. ChatGPT then registers or identifies its client and starts the browser authorization flow.

## Connect Codex

Add this entry to `~/.codex/config.toml`, replacing the example path with the installed executable. Open a new Codex session and use `/mcp` to check that `search_posts` is listed. [Codex MCP configuration](https://developers.openai.com/codex/mcp)

```toml
[mcp_servers.astra-feed]
command = "/absolute/path/to/astra-mcp/.venv/bin/astra-mcp"
env_vars = ["ASTRA_FEED_API_KEY"]
```

## Connect Claude Code

Add the following server to the `.mcp.json` in the project where you use Claude Code. Substitute the executable path and keep the environment-variable reference as written. Open Claude Code in that project, approve the project server when prompted, and check `/mcp`. [Claude Code MCP configuration](https://code.claude.com/docs/en/mcp)

```json
{
  "mcpServers": {
    "astra-feed": {
      "type": "stdio",
      "command": "/absolute/path/to/astra-mcp/.venv/bin/astra-mcp",
      "env": { "ASTRA_FEED_API_KEY": "${ASTRA_FEED_API_KEY}" }
    }
  }
}
```

## Search the feed

Try asking **“Use Astra to find the 10 newest qualified backend posts mentioning Python and give me the original links.”**

The tool defaults to 20 qualified posts, newest first. A call such as `{"role":"backend","query":"Python","limit":10}` returns `posts` and `next_cursor`. To continue, pass the returned cursor with the same filters. A null cursor means you reached the end.

| Argument | Accepted values |
| --- | --- |
| `qualification` | `qualified` (default) or `all` |
| `role` | `agentic`, `founding`, `fullstack`, `backend`, `frontend`, `swe`, `ai/ml` |
| `query` | Text or author search, up to 200 characters |
| `posted_from`, `posted_to` | Inclusive UTC publication dates in `YYYY-MM-DD` format |
| `limit` | 1–20 posts |
| `cursor` | Opaque cursor returned by the previous call |

Each result includes the cached text, author handle, publication time, original X link, detected roles, base hiring score, hiring-source label, and cached short-link destinations.

## Test

```sh
uv run --locked python -m unittest discover -s tests -v
```

The tests exercise stdio, Streamable HTTP, OAuth discovery, browser consent, token rotation and revocation against an offline feed fixture.
