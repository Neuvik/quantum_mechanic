# ================================================================
# TECHNIQUE: discovery/enum_k8s_permissions
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1069 — Permission Groups Discovery
#
# PURPOSE:   Enumerate exactly what the active Kubernetes principal
#            is allowed to do in a namespace, using the API server's
#            own SelfSubjectRulesReview — the same call behind
#            `kubectl auth can-i --list`. This is the single most
#            useful first move after landing a kubeconfig or a
#            stolen service-account token: the cluster tells you
#            your own effective permissions, no guessing.
#
# PROVIDERS: Kubernetes
#
# HOW IT WORKS:
#   Posts a SelfSubjectRulesReview for the target namespace. The
#   API server returns the resource rules (verbs × apiGroups ×
#   resources) and non-resource rules the caller holds there. We
#   flag the rules that matter offensively (wildcards, secret
#   access, pod/exec creation, impersonate/escalate/bind).
#
# DETECTION (Blue Team):
#   API audit log: SelfSubjectRulesReview (authorization.k8s.io).
#   Benign tooling rarely calls it in bulk; a service-account token
#   running `can-i --list` outside its workload is a strong
#   enumeration signal. Alert on SelfSubjectRulesReview from
#   service accounts, especially across multiple namespaces.
#
# SAFE:     Yes — read-only self-review, no cluster state changes.
# ================================================================

from __future__ import annotations

import logging
from typing import Any

from kubernetes import client
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import Parameter, technique

logger = logging.getLogger(__name__)

LOOT_ITEMS_KEY = "resource_rules"
LOOT_SCHEMA = [
    ("verbs", "Verbs", "white"),
    ("api_groups", "API Groups", "dim"),
    ("resources", "Resources", "cyan"),
    ("dangerous", "Risk", "red"),
]

# Resources whose read access alone is offensively valuable.
_SENSITIVE_RESOURCES = {"secrets", "*"}
_READ_VERBS = {"get", "list", "watch"}
# Verbs that are an escalation primitive on their own, regardless of resource.
_PRIVILEGE_VERBS = {"impersonate", "escalate", "bind"}
# Code-execution / token-mount surface.
_EXEC_RESOURCES = {"pods", "pods/exec", "pods/attach"}
# RBAC objects: creating/editing these is a direct privilege-escalation path.
_RBAC_RESOURCES = {"roles", "clusterroles", "rolebindings", "clusterrolebindings"}
_RBAC_WRITE_VERBS = {"create", "update", "patch", "delete"}
# Self-review resources (SelfSubjectRulesReview/AccessReview, TokenReview, etc.)
# are granted to EVERY authenticated principal by the default system roles, so a
# `create` grant on them is noise, never a signal.
_SELF_REVIEW_RESOURCES = {
    "selfsubjectaccessreviews",
    "selfsubjectrulesreviews",
    "selfsubjectreviews",
    "localsubjectaccessreviews",
    "subjectaccessreviews",
    "tokenreviews",
}


@technique(
    technique_id="discovery/enum_k8s_permissions",
    tactic="discovery",
    mitre_id="T1069",
    providers=["kubernetes"],
    severity="info",
    safe=True,
    description="Enumerate the active principal's effective permissions in a namespace "
    "(SelfSubjectRulesReview / `kubectl auth can-i --list`).",
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
    parameters=[
        Parameter(
            name="namespace",
            description="Namespace to review permissions in (defaults to the session namespace).",
            required=False,
            example="kube-system",
        ),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate the caller's effective permissions via SelfSubjectRulesReview.

    Args:
        ctx: Execution context with an active kubernetes session.

    Returns:
        Dict with the resource/non-resource rules and flagged
        dangerous grants for the target namespace.
    """
    if ctx.provider_name != "kubernetes":
        return {
            "error": f"Provider {ctx.provider_name} not supported by enum_k8s_permissions.",
            "resource_rules": [],
        }

    session = ctx.session or {}
    api_client = session.get("api_client")
    if api_client is None:
        return {"error": "No active Kubernetes session.", "resource_rules": []}

    namespace = ctx.get_param("namespace") or session.get("namespace") or "default"

    auth_api = client.AuthorizationV1Api(api_client)
    body = client.V1SelfSubjectRulesReview(
        spec=client.V1SelfSubjectRulesReviewSpec(namespace=namespace)
    )

    try:
        review = auth_api.create_self_subject_rules_review(body)
    except ApiException as e:
        return {
            "status": "error",
            "error": f"SelfSubjectRulesReview failed (HTTP {e.status}): {e.reason}",
            "namespace": namespace,
            "resource_rules": [],
        }

    status = review.status
    rules_raw = status.resource_rules or []
    non_resource_raw = status.non_resource_rules or []
    incomplete = bool(getattr(status, "incomplete", False))

    resource_rules: list[dict[str, Any]] = []
    dangerous: list[dict[str, Any]] = []

    for rule in rules_raw:
        verbs = list(rule.verbs or [])
        api_groups = list(rule.api_groups or [])
        resources = list(rule.resources or [])
        resource_names = list(getattr(rule, "resource_names", None) or [])

        is_dangerous = _is_dangerous_rule(verbs, resources)
        item = {
            "verbs": ",".join(verbs),
            "api_groups": ",".join(g if g else '""' for g in api_groups) or '""',
            "resources": ",".join(resources),
            "resource_names": ",".join(resource_names),
            "dangerous": "⚠" if is_dangerous else "",
        }
        resource_rules.append(item)
        if is_dangerous:
            dangerous.append(item)
            ctx.discovery("k8s_permission", f"{','.join(verbs)} on {','.join(resources)}")

    non_resource_rules = [
        {
            "verbs": ",".join(r.verbs or []),
            "non_resource_urls": ",".join(getattr(r, "non_resource_ur_ls", None) or []),
        }
        for r in non_resource_raw
    ]

    if dangerous:
        ctx.finding(
            title=f"Over-privileged access in namespace '{namespace}'",
            severity="medium",
            description=(
                f"The active principal holds {len(dangerous)} high-impact permission rule(s) "
                f"in namespace '{namespace}' (wildcards, secret access, or "
                "create/impersonate/escalate/bind verbs)."
            ),
            evidence={"namespace": namespace, "dangerous_rules": dangerous},
            mitre_id="T1069",
        )

    return {
        "status": "success",
        "namespace": namespace,
        "incomplete": incomplete,
        "resource_rules": resource_rules,
        "non_resource_rules": non_resource_rules,
        "dangerous": dangerous,
    }


def _is_dangerous_rule(verbs: list[str], resources: list[str]) -> bool:
    """Flag a rule that confers notable offensive capability.

    Deliberately precise rather than broad: a bare mutating verb
    (create/update/...) on an arbitrary resource is NOT treated as
    dangerous, because every authenticated principal holds such grants
    (e.g. `create` on the self-review resources). Flagging those would
    raise a finding for every credential and drown the real signal.
    """
    verb_set = {v.lower() for v in verbs}
    resource_set = {r.lower() for r in resources}

    # Self-review-only grants are universal — never a signal.
    if resource_set and resource_set <= _SELF_REVIEW_RESOURCES:
        return False
    # Wildcard verb on anything, or any verb on a wildcard resource.
    if "*" in verb_set or "*" in resource_set:
        return True
    # Read access to secrets.
    if resource_set & _SENSITIVE_RESOURCES and verb_set & _READ_VERBS:
        return True
    # Escalation primitives (impersonate/escalate/bind) on any resource.
    if verb_set & _PRIVILEGE_VERBS:
        return True
    # Creating a pod/exec = code execution + token mount.
    if resource_set & _EXEC_RESOURCES and "create" in verb_set:
        return True
    # Writing RBAC objects = direct privilege escalation.
    return bool(resource_set & _RBAC_RESOURCES and verb_set & _RBAC_WRITE_VERBS)
