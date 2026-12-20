# ================================================================
# TECHNIQUE: discovery/enum_k8s_pods
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1613 — Container and Resource Discovery
#
# PURPOSE:   Inventory pods across the cluster (or one namespace),
#            recording each pod's service account and the security
#            context flags that make it a node-escape or
#            lateral-movement candidate (privileged, hostPID,
#            hostNetwork, hostIPC, hostPath mounts).
#
# PROVIDERS: Kubernetes
#
# HOW IT WORKS:
#   Lists pods via the core API. For every pod it extracts the
#   bound service account (whose token may be mountable/stealable)
#   and inspects pod- and container-level security context to flag
#   containers that share the host's namespaces or run privileged —
#   the classic "break out to the node" set.
#
# DETECTION (Blue Team):
#   API audit log: list/watch on pods at cluster scope
#   (list_pod_for_all_namespaces). A service-account token listing
#   pods cluster-wide is unusual for most workloads. Pair with
#   admission-control policy (Pod Security Standards) that should
#   already forbid the privileged/hostPath pods this surfaces.
#
# SAFE:     Yes — read-only pod enumeration, no state changes.
# ================================================================

from __future__ import annotations

import logging
from typing import Any

from kubernetes import client
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import Parameter, technique

logger = logging.getLogger(__name__)

LOOT_ITEMS_KEY = "pods"
LOOT_SCHEMA = [
    ("namespace", "Namespace", "dim"),
    ("name", "Pod", "white"),
    ("service_account", "ServiceAccount", "cyan"),
    ("node", "Node", "dim"),
    ("risk_flags", "Risk", "red"),
]


@technique(
    technique_id="discovery/enum_k8s_pods",
    tactic="discovery",
    mitre_id="T1613",
    providers=["kubernetes"],
    severity="info",
    safe=True,
    description="Inventory pods and flag node-escape candidates "
    "(privileged, hostPID/hostNetwork/hostIPC, hostPath mounts).",
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
    parameters=[
        Parameter(
            name="namespace",
            description="Limit to one namespace (defaults to all namespaces).",
            required=False,
            example="default",
        ),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate pods and flag host-namespace / privileged escape candidates.

    Args:
        ctx: Execution context with an active kubernetes session.

    Returns:
        Dict with the pod inventory and the subset flagged as
        escape candidates.
    """
    if ctx.provider_name != "kubernetes":
        return {
            "error": f"Provider {ctx.provider_name} not supported by enum_k8s_pods.",
            "pods": [],
        }

    session = ctx.session or {}
    api_client = session.get("api_client")
    if api_client is None:
        return {"error": "No active Kubernetes session.", "pods": []}

    namespace = ctx.get_param("namespace")
    core = client.CoreV1Api(api_client)

    try:
        if namespace:
            pod_list = core.list_namespaced_pod(namespace)
        else:
            pod_list = core.list_pod_for_all_namespaces()
    except ApiException as e:
        return {
            "status": "error",
            "error": f"Pod listing failed (HTTP {e.status}): {e.reason}",
            "pods": [],
        }

    pods: list[dict[str, Any]] = []
    escape_candidates: list[dict[str, Any]] = []

    for pod in pod_list.items:
        spec = pod.spec
        meta = pod.metadata
        flags = _risk_flags(spec)
        item = {
            "namespace": meta.namespace,
            "name": meta.name,
            "service_account": spec.service_account_name or "default",
            "node": spec.node_name or "",
            "risk_flags": ",".join(flags),
        }
        pods.append(item)
        if flags:
            escape_candidates.append(item)
            ctx.discovery(
                "k8s_escape_candidate", f"{meta.namespace}/{meta.name}: {','.join(flags)}"
            )

    if escape_candidates:
        ctx.finding(
            title="Pods with host-namespace or privileged access",
            severity="high",
            description=(
                f"{len(escape_candidates)} pod(s) run privileged or share a host namespace "
                "(hostPID/hostNetwork/hostIPC) or mount a hostPath — each is a candidate for "
                "breakout to the underlying node."
            ),
            evidence={"escape_candidates": escape_candidates},
            mitre_id="T1613",
        )

    return {
        "status": "success",
        "namespace": namespace or "*",
        "pod_count": len(pods),
        "pods": pods,
        "escape_candidates": escape_candidates,
    }


def _risk_flags(spec: Any) -> list[str]:
    """Return the host-namespace / privilege flags set on a pod spec."""
    flags: list[str] = []
    if getattr(spec, "host_pid", False):
        flags.append("hostPID")
    if getattr(spec, "host_network", False):
        flags.append("hostNetwork")
    if getattr(spec, "host_ipc", False):
        flags.append("hostIPC")

    for vol in spec.volumes or []:
        if getattr(vol, "host_path", None) is not None:
            flags.append("hostPath")
            break

    for container in spec.containers or []:
        sc = getattr(container, "security_context", None)
        if sc is None:
            continue
        if getattr(sc, "privileged", False):
            flags.append("privileged")
        if getattr(sc, "allow_privilege_escalation", False):
            flags.append("allowPrivEsc")
        caps = getattr(sc, "capabilities", None)
        added = getattr(caps, "add", None) if caps else None
        if added and any(c.upper() in ("SYS_ADMIN", "ALL") for c in added):
            flags.append("capSYS_ADMIN")

    # De-duplicate while preserving order.
    seen: set[str] = set()
    unique: list[str] = []
    for f in flags:
        if f not in seen:
            seen.add(f)
            unique.append(f)
    return unique
