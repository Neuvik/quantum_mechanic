# ================================================================
# MODULE: quantum_mechanic.agent.mcp_server
# ----------------------------------------------------------------
# PURPOSE:   MCP (Model Context Protocol) server for Quantum Mechanic.
#            Exposes the technique catalog to MCP clients (Claude
#            Desktop / Claude Code, etc.) as tools, over stdio.
#
#            An adapter over the SAME capability layer as `--agent`
#            (ProviderRegistry / TechniqueLoader / TechniqueRunner) —
#            no new technique logic. The vertical slice ships generic
#            tools (list_techniques / run_technique / list_credentials);
#            per-technique tools with rich schemas are a future refinement.
#
#            SAFETY: non-safe techniques ARE reachable (owner decision),
#            but run_technique is annotated destructive and every
#            technique's `safe` flag is surfaced via list_techniques.
#            `--safe-only` restricts the server to safe techniques.
#            See docs/design/2026-11-28-mcp-server.md.
#
# USAGE:     qm mcp serve --workspace <name> [--safe-only]
# ================================================================

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Any

from quantum_mechanic import __version__
from quantum_mechanic.agent.mode import _build_registry
from quantum_mechanic.core.loader import TechniqueLoader
from quantum_mechanic.core.runner import TechniqueRunner
from quantum_mechanic.core.workspace import Workspace

logger = logging.getLogger(__name__)

_INSTALL_HINT = (
    "The MCP SDK is not installed. Install the optional extra:\n"
    "    uv sync --extra mcp"
)


def _load_mcp() -> tuple[Any, Any]:
    """Import the MCP SDK, raising a friendly RuntimeError if it's absent."""
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.types import ToolAnnotations
    except ImportError as exc:  # pragma: no cover - exercised via run_mcp_server
        raise RuntimeError(_INSTALL_HINT) from exc
    return MCPServer, ToolAnnotations


def _technique_summary(meta: Any) -> dict[str, Any]:
    """Serialise a technique's metadata for list_techniques."""
    return {
        "id": meta.id,
        "tactic": meta.tactic,
        "providers": meta.providers,
        "safe": meta.safe,
        "description": meta.description,
        "parameters": [
            {
                "name": p.name,
                "type": str(p.type),
                "required": p.required,
                "description": p.description,
            }
            for p in (meta.parameters or [])
        ],
    }


def build_server(
    workspace: str | None = None,
    *,
    safe_only: bool = False,
    workspace_dir: Path | None = None,
) -> Any:
    """Build (but do not run) the QM MCP server with its tools registered."""
    MCPServer, ToolAnnotations = _load_mcp()

    registry = _build_registry()
    loader = TechniqueLoader()
    loader.load_all()

    server = MCPServer(
        name="quantum-mechanic",
        version=__version__,
        instructions=(
            "Quantum Mechanic — cross-cloud offensive security techniques. "
            "Call list_techniques to discover technique ids and their parameters, "
            "then run_technique to execute one. Check each technique's `safe` flag "
            "before running; non-safe techniques can change or exfiltrate state."
        ),
    )

    # ----------------------------------------------------------------
    # list_techniques — discovery (read-only)
    # ----------------------------------------------------------------
    def list_techniques() -> list[dict[str, Any]]:
        """List available techniques with their ids, tactics, providers,
        `safe` flag, and parameter schemas."""
        out: list[dict[str, Any]] = []
        for t in loader.list_all():
            meta = t.metadata
            if safe_only and not meta.safe:
                continue
            out.append(_technique_summary(meta))
        return out

    server.add_tool(
        list_techniques,
        name="list_techniques",
        description="Discover available QM techniques and their parameters.",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )

    # ----------------------------------------------------------------
    # list_credentials — workspace context (read-only, ids only)
    # ----------------------------------------------------------------
    def list_credentials(workspace_name: str | None = None) -> list[dict[str, Any]]:
        """List credentials in the workspace (ids and metadata only — never
        secret material)."""
        name = workspace_name or workspace
        if not name:
            return [{"error": "no workspace selected; pass workspace_name"}]
        try:
            ws = Workspace.load(name, workspace_dir=workspace_dir)
        except Exception as exc:
            return [{"error": f"could not load workspace '{name}': {exc}"}]
        try:
            return [
                {
                    "id": c.id,
                    "provider": c.provider,
                    "type": c.credential_type,
                    "identity": c.friendly_name,
                    "status": c.status,
                }
                for c in ws.list_credentials()
            ]
        finally:
            ws.close()

    server.add_tool(
        list_credentials,
        name="list_credentials",
        description="List workspace credentials (ids only, no secrets).",
        annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),
    )

    # ----------------------------------------------------------------
    # run_technique — execution (potentially destructive)
    # ----------------------------------------------------------------
    def run_technique(
        technique_id: str,
        credential_id: int | None = None,
        params: dict[str, Any] | None = None,
        workspace_name: str | None = None,
        safe_mode: bool = False,
        summarize: bool = False,
    ) -> dict[str, Any]:
        """Run a QM technique by id and return its structured result. Non-safe
        techniques are permitted; consult the `safe` flag from list_techniques
        first. `safe_mode` requests a dry-run where the technique supports it.
        `summarize=true` returns a compact AI-oriented summary instead of the
        full raw result (handy for keeping context small)."""
        name = workspace_name or workspace
        if not name:
            return {"ok": False, "error": "no workspace selected; pass workspace_name"}

        registered = loader.get(technique_id)
        if registered is None:
            return {"ok": False, "error": f"unknown technique: {technique_id}"}
        if safe_only and not registered.metadata.safe:
            return {
                "ok": False,
                "error": (
                    f"technique {technique_id} is non-safe and this server "
                    "was started with --safe-only"
                ),
            }

        try:
            ws = Workspace.load(name, workspace_dir=workspace_dir)
        except Exception as exc:
            return {"ok": False, "error": f"could not load workspace '{name}': {exc}"}
        try:
            if credential_id is not None:
                ws.active_credential_id = credential_id
            runner = TechniqueRunner(ws, loader, registry)
            result = runner.run(
                technique_id,
                credential_id=credential_id,
                params=params or {},
                safe_mode=safe_mode,
            )
            ok = result.status == "success"
            if summarize:
                from quantum_mechanic.agent.summarizer import summarize as _summarize

                payload = _summarize(
                    technique_id=technique_id,
                    tactic=registered.metadata.tactic,
                    provider=result.provider,
                    data=result.data,
                    ok=ok,
                    ms=result.duration_ms,
                    api_calls=result.api_calls,
                    error=result.error,
                ).to_dict()
            else:
                payload = result.to_dict()
            # The runner's no-credential message is shell-centric ("Run 'use <id>'");
            # translate it for MCP clients, which select a credential via credential_id.
            err = payload.get("error")
            if isinstance(err, str) and "Run 'use <id>' to select one." in err:
                payload["error"] = err.replace(
                    "Run 'use <id>' to select one.",
                    "Pass credential_id to run_technique (see list_credentials).",
                )
            return {"ok": ok, "result": payload}
        except Exception as exc:  # never crash the server on a single call
            logger.exception("run_technique failed")
            return {"ok": False, "error": str(exc)}
        finally:
            ws.close()

    server.add_tool(
        run_technique,
        name="run_technique",
        description=(
            "Run a technique by id. NON-SAFE techniques are reachable — check the "
            "`safe` flag from list_techniques before calling."
        ),
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True),
    )

    return server


def run_mcp_server(args: Any, workspace_dir: Path | None = None) -> None:
    """Entry point for `qm mcp serve` — build the server and serve over stdio.

    stdout is the JSON-RPC channel, so all logging goes to stderr.
    """
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.WARNING)
    root_logger.addHandler(logging.StreamHandler(sys.stderr))

    try:
        server = build_server(
            workspace=getattr(args, "workspace", None),
            safe_only=getattr(args, "safe_only", False),
            workspace_dir=workspace_dir,
        )
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc

    server.run(transport="stdio")
