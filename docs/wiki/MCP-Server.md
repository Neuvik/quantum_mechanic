# MCP Server

> **`🔓 PUBLIC`**

| | |
|---|---|
| **Version** | 2026.11.0 |
| **Issued** | 2026-11-28 |
| **Last reviewed** | 2026-11-28 |
| **Status** | Active |

---

Quantum Mechanic can run as an [MCP](https://modelcontextprotocol.io) (Model
Context Protocol) server, exposing its technique catalog as **tools** to any MCP
client — Claude Desktop, Claude Code, and others. The client calls QM natively
over the protocol instead of shelling out to `qm --agent` and parsing JSON.

It is an adapter over the same engine as the shell and `--agent`: the same
techniques, workspaces, credentials, and loot. No secrets cross the MCP boundary —
only credential **ids** and technique results.

## 1. Install

The MCP SDK is an optional extra:

```bash
uv sync --extra mcp
```

The base install and `qm --agent` work without it.

## 2. Run

```bash
qm mcp serve --workspace <name>        # serve over stdio
qm mcp serve --workspace <name> --safe-only   # only safe techniques
```

The server speaks JSON-RPC over stdio — the transport local MCP clients spawn. It
does not open a network port (remote/HTTP transport is a future addition).

## 3. Connect a client

Point your MCP client at the command. For Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "quantum-mechanic": {
      "command": "uv",
      "args": ["run", "qm", "mcp", "serve", "--workspace", "<name>"]
    }
  }
}
```

Use an absolute path to the project (or a wrapper script) if the client does not
start in the repo directory.

## 4. Tools

| Tool | What it does |
|---|---|
| `list_techniques` | Lists every available technique with its id, tactic, providers, `safe` flag, and parameter schema. Call this first to discover what to run. |
| `list_credentials` | Lists the workspace's credentials — ids and metadata only, never secret material. |
| `run_technique` | Runs a technique by id and returns its structured result. Inputs: `technique_id` (required), `credential_id`, `params` (object), `workspace_name`, `safe_mode`, `summarize` (compact AI-oriented summary instead of the full raw result). |

A typical flow: `list_techniques` → pick an id and read its parameters →
`list_credentials` → `run_technique(technique_id, credential_id, params)`.

## 5. Safety

QM is an offensive framework, so the MCP surface is explicit about risk:

- **Non-safe techniques are reachable.** The server does not hide them, but it
  marks them: `run_technique` carries the MCP `destructiveHint`, `list_techniques`
  is `readOnlyHint`, and every technique's `safe` flag is in the listing so a
  client (or a human-in-the-loop) can gate destructive calls.
- **`--safe-only`** restricts the server to `safe=True` techniques — it both hides
  non-safe techniques from `list_techniques` and refuses to run them. Use it for
  demos or conservative deployments.
- The server never auto-confirms a destructive in-technique prompt.

Run the server only against workspaces and credentials you are authorized to use,
exactly as with the shell.

## Change Log

| Rev | Date | Change |
|-----|------|--------|
| 1.0 | 2026-11-28 | Initial guide: `qm mcp serve` stdio server, install extra, client config, the three generic tools, and the safety model (non-safe reachable + annotated; `--safe-only`). |
