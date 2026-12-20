# ================================================================
# TECHNIQUE: discovery/enum_k8s_rbac
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1069.003 — Permission Groups Discovery: Cloud Groups
#
# PURPOSE:   Enumerate cluster RBAC — Roles, ClusterRoles, and their
#            bindings — and flag the role DEFINITIONS that grant
#            dangerous capability (wildcards, secret access,
#            pod/exec creation, impersonate/escalate/bind). Reports
#            the dangerous definitions plus binding counts; mapping
#            individual subjects to those roles (who holds what) is
#            a planned follow-up.
#
# PROVIDERS: Kubernetes
#
# HOW IT WORKS:
#   Lists Roles/ClusterRoles and Role/ClusterRole bindings via the
#   rbac.authorization.k8s.io API, inspects each rule set for
#   high-impact verb/resource combinations, and reports the
#   dangerous definitions plus overall counts. Each API group is
#   queried independently so a 403 on one does not abort the rest —
#   the result is marked 'partial' when some reads are denied.
#
# DETECTION (Blue Team):
#   API audit log: list on roles/clusterroles/rolebindings/
#   clusterrolebindings. Cluster-wide RBAC enumeration by a
#   workload identity is a reconnaissance signal. Alert on list of
#   clusterroles/clusterrolebindings from service accounts.
#
# SAFE:     Yes — read-only RBAC enumeration, no state changes.
# ================================================================

from __future__ import annotations

import logging
from typing import Any

from kubernetes import client
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import technique

logger = logging.getLogger(__name__)

LOOT_ITEMS_KEY = "dangerous_roles"
LOOT_SCHEMA = [
    ("scope", "Scope", "dim"),
    ("namespace", "Namespace", "dim"),
    ("name", "Role", "white"),
    ("reasons", "Why", "red"),
]

_DANGEROUS_VERBS = {"*", "create", "update", "patch", "delete", "impersonate", "escalate", "bind"}
_SENSITIVE_RESOURCES = {"secrets", "*"}
_EXEC_RESOURCES = {"pods/exec", "pods/attach", "pods"}


@technique(
    technique_id="discovery/enum_k8s_rbac",
    tactic="discovery",
    mitre_id="T1069.003",
    providers=["kubernetes"],
    severity="info",
    safe=True,
    description="Enumerate Roles/ClusterRoles and bindings; flag definitions granting "
    "dangerous capability (wildcards, secrets, pod/exec, impersonate/escalate/bind).",
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate cluster RBAC and flag dangerous role definitions.

    Args:
        ctx: Execution context with an active kubernetes session.

    Returns:
        Dict with RBAC counts, the flagged dangerous roles, and a
        'partial' status if some reads were denied.
    """
    if ctx.provider_name != "kubernetes":
        return {
            "error": f"Provider {ctx.provider_name} not supported by enum_k8s_rbac.",
            "dangerous_roles": [],
        }

    session = ctx.session or {}
    api_client = session.get("api_client")
    if api_client is None:
        return {"error": "No active Kubernetes session.", "dangerous_roles": []}

    rbac = client.RbacAuthorizationV1Api(api_client)
    denied: list[str] = []
    dangerous_roles: list[dict[str, Any]] = []

    cluster_roles = _safe_list(rbac.list_cluster_role, "clusterroles", denied)
    roles = _safe_list(rbac.list_role_for_all_namespaces, "roles", denied)
    cluster_role_bindings = _safe_list(
        rbac.list_cluster_role_binding, "clusterrolebindings", denied
    )
    role_bindings = _safe_list(
        rbac.list_role_binding_for_all_namespaces, "rolebindings", denied
    )

    for role in cluster_roles:
        reasons = _dangerous_reasons(role.rules or [])
        if reasons:
            dangerous_roles.append(
                {
                    "scope": "cluster",
                    "namespace": "",
                    "name": role.metadata.name,
                    "reasons": "; ".join(reasons),
                }
            )

    for role in roles:
        reasons = _dangerous_reasons(role.rules or [])
        if reasons:
            dangerous_roles.append(
                {
                    "scope": "namespace",
                    "namespace": role.metadata.namespace or "",
                    "name": role.metadata.name,
                    "reasons": "; ".join(reasons),
                }
            )

    for item in dangerous_roles:
        ctx.discovery("k8s_dangerous_role", f"{item['scope']}:{item['name']}")

    if dangerous_roles:
        ctx.finding(
            title="RBAC roles granting dangerous capabilities",
            severity="medium",
            description=(
                f"{len(dangerous_roles)} Role/ClusterRole definition(s) grant high-impact "
                "permissions (wildcards, secret access, pod/exec, or "
                "impersonate/escalate/bind). Subjects bound to these are escalation targets."
            ),
            evidence={"dangerous_roles": dangerous_roles},
            mitre_id="T1069.003",
        )

    status = "partial" if denied else "success"
    return {
        "status": status,
        "denied": denied,
        "counts": {
            "cluster_roles": len(cluster_roles),
            "roles": len(roles),
            "cluster_role_bindings": len(cluster_role_bindings),
            "role_bindings": len(role_bindings),
        },
        "dangerous_roles": dangerous_roles,
    }


def _safe_list(list_fn: Any, label: str, denied: list[str]) -> list[Any]:
    """Call an RBAC list endpoint, recording denials instead of raising."""
    try:
        return list(list_fn().items)
    except ApiException as e:
        logger.debug("RBAC list %s failed (HTTP %s): %s", label, e.status, e.reason)
        denied.append(label)
        return []


def _dangerous_reasons(rules: list[Any]) -> list[str]:
    """Return human-readable reasons a role's rules are dangerous."""
    reasons: list[str] = []
    for rule in rules:
        verbs = {v.lower() for v in (rule.verbs or [])}
        resources = {r.lower() for r in (rule.resources or [])}

        if "*" in verbs and "*" in resources:
            reasons.append("wildcard verbs on wildcard resources (cluster-admin-like)")
            continue
        if resources & _SENSITIVE_RESOURCES and verbs & {"get", "list", "watch", "*"}:
            reasons.append("read access to secrets")
        if resources & _EXEC_RESOURCES and verbs & {"create", "*"}:
            reasons.append("pod/exec creation")
        if "impersonate" in verbs:
            reasons.append("impersonate (assume other identities)")
        if "escalate" in verbs:
            reasons.append("escalate (grant self more RBAC)")
        if "bind" in verbs:
            reasons.append("bind (attach roles to subjects)")

    # De-duplicate preserving order.
    seen: set[str] = set()
    unique: list[str] = []
    for r in reasons:
        if r not in seen:
            seen.add(r)
            unique.append(r)
    return unique
