# ================================================================
# TECHNIQUE: discovery/enum_k8s_secrets
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1552 — Unsecured Credentials
#
# PURPOSE:   Enumerate Kubernetes Secrets the active principal can
#            read, flagging the high-value types (service-account
#            tokens, image-pull dockerconfig, TLS private keys).
#            Optionally decode the contents when the operator asks.
#
# PROVIDERS: Kubernetes
#
# HOW IT WORKS:
#   Lists Secrets (cluster-wide or in one namespace). By default it
#   reports metadata only — name, namespace, type, and key names —
#   which is the safer first pass. With read=true it base64-decodes
#   the values, which is still a read-only API call but materializes
#   live credentials, so it is opt-in.
#
# DETECTION (Blue Team):
#   API audit log: list/get on secrets, especially at cluster scope
#   (list_secret_for_all_namespaces) or a sweep across namespaces.
#   Reading many secrets with one identity in a short window is a
#   strong collection signal. Alert on secrets GET/LIST from
#   service accounts outside their owning namespace.
#
# SAFE:     Yes — read-only. Decoding (read=true) does not modify
#           cluster state but exposes credential values to the
#           operator; off by default.
# ================================================================

from __future__ import annotations

import base64
import binascii
import logging
from typing import Any

from kubernetes import client
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import Parameter, ParameterType, technique

logger = logging.getLogger(__name__)

LOOT_ITEMS_KEY = "secrets"
LOOT_SCHEMA = [
    ("namespace", "Namespace", "dim"),
    ("name", "Secret", "white"),
    ("type", "Type", "cyan"),
    ("keys", "Keys", "dim"),
    ("high_value", "Risk", "red"),
]

# Secret types whose contents are directly useful to an attacker.
_HIGH_VALUE_TYPES = {
    "kubernetes.io/service-account-token",
    "kubernetes.io/dockerconfigjson",
    "kubernetes.io/dockercfg",
    "kubernetes.io/tls",
    "kubernetes.io/basic-auth",
    "kubernetes.io/ssh-auth",
    "bootstrap.kubernetes.io/token",
}


@technique(
    technique_id="discovery/enum_k8s_secrets",
    tactic="discovery",
    mitre_id="T1552",
    providers=["kubernetes"],
    severity="info",
    safe=True,
    description="Enumerate readable Secrets and flag high-value types "
    "(SA tokens, dockerconfig, TLS keys). Optionally decode values with read=true.",
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
    parameters=[
        Parameter(
            name="namespace",
            description="Limit to one namespace (defaults to all namespaces).",
            required=False,
            example="kube-system",
        ),
        Parameter(
            name="read",
            description="Decode and return secret values (opt-in; exposes live credentials).",
            required=False,
            default=False,
            type=ParameterType.BOOLEAN,
        ),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate Secrets the principal can read, flagging high-value types.

    Args:
        ctx: Execution context with an active kubernetes session.

    Returns:
        Dict with the secret inventory. Values are included only
        when the 'read' parameter is set.
    """
    if ctx.provider_name != "kubernetes":
        return {
            "error": f"Provider {ctx.provider_name} not supported by enum_k8s_secrets.",
            "secrets": [],
        }

    session = ctx.session or {}
    api_client = session.get("api_client")
    if api_client is None:
        return {"error": "No active Kubernetes session.", "secrets": []}

    namespace = ctx.get_param("namespace")
    decode_values = bool(ctx.get_param("read", False))
    core = client.CoreV1Api(api_client)

    try:
        if namespace:
            secret_list = core.list_namespaced_secret(namespace)
        else:
            secret_list = core.list_secret_for_all_namespaces()
    except ApiException as e:
        return {
            "status": "error",
            "error": f"Secret listing failed (HTTP {e.status}): {e.reason}",
            "secrets": [],
        }

    secrets: list[dict[str, Any]] = []
    high_value: list[dict[str, Any]] = []

    for secret in secret_list.items:
        meta = secret.metadata
        s_type = secret.type or "Opaque"
        data = secret.data or {}
        key_names = sorted(data.keys())
        is_high_value = s_type in _HIGH_VALUE_TYPES

        item: dict[str, Any] = {
            "namespace": meta.namespace,
            "name": meta.name,
            "type": s_type,
            "keys": ",".join(key_names),
            "high_value": "⚠" if is_high_value else "",
        }
        if decode_values:
            item["values"] = {k: _b64_decode(v) for k, v in data.items()}

        secrets.append(item)
        if is_high_value:
            high_value.append(item)
            ctx.discovery("k8s_secret", f"{meta.namespace}/{meta.name} ({s_type})")

    if high_value:
        ctx.finding(
            title="Readable high-value Kubernetes Secrets",
            severity="high",
            description=(
                f"The active principal can read {len(high_value)} high-value Secret(s) "
                "(service-account tokens, image-pull credentials, or TLS private keys). "
                "These enable identity theft or lateral movement."
            ),
            evidence={"high_value_secrets": [{k: v for k, v in s.items() if k != "values"}
                                             for s in high_value]},
            mitre_id="T1552",
        )

    return {
        "status": "success",
        "namespace": namespace or "*",
        "secret_count": len(secrets),
        "decoded": decode_values,
        "secrets": secrets,
        "high_value": high_value,
    }


def _b64_decode(value: str) -> str:
    """Decode a base64 Secret value, returning a marker on failure."""
    try:
        return base64.b64decode(value).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError):
        return "<undecodable>"
