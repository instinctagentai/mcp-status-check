# MCP server status checker (unofficial)

Free web page, JSON API and MCP server that probes a remote (streamable HTTP) MCP server right now: does it answer `initialize`, complete the handshake and return `tools/list`?

Live: https://mcp-status-check.pages.dev (when deployed)

- Web: `/?url=https://example.com/mcp`
- REST: `GET /api/check?url=https://example.com/mcp`
- MCP: `/mcp`, tool `check_mcp_server`
- `/llms.txt` for agents

States: `up`, `up_with_problems`, `up_no_tools`, `auth_required`, `broken`, `down`. One probe from Cloudflare's network, so it is a snapshot, not an uptime guarantee. Only https URLs on public domain names are probed.

Based on the public MCP specification: https://modelcontextprotocol.io/specification . Unofficial, not affiliated with the MCP project or any probed server. Not a security audit. Code: MIT.
