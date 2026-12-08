# Astra MCP

Use `search_posts` in Codex or Claude Code to find hiring posts already stored in Astra. The MCP server runs locally over stdio and calls `GET https://134.209.211.194/api/v1/posts`. Each call reads one page and uses zero X credits.

## Install

Clone this private repository with an authorized GitHub account and install the locked Python environment with [uv](https://docs.astral.sh/uv/).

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

The tests use an offline feed fixture and launch the installed command through an MCP stdio client.
