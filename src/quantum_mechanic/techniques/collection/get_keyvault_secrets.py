# ================================================================
# TECHNIQUE: collection/get_keyvault_secrets
# ----------------------------------------------------------------
# TACTIC:    Collection (TA0009)
# ATT&CK:    T1555.006 — Credentials from Password Stores: Cloud Secrets Management Stores
#
# PURPOSE:
#   DEPRECATED alias — the canonical cross-provider secret-retrieval
#   surface is `collection/get_secrets` (ADR-005). This wrapper is
#   retained only for compatibility and is scheduled for removal. It
#   emits a deprecation warning, then delegates to run_secret_collection.
#
# PROVIDERS: aws, azure, gcp, oci
#
# HOW IT WORKS:
#   Delegates to collection/get_secrets (run_secret_collection) — the
#   per-provider secrets-manager retrieval (AWS GetSecretValue, Azure Key
#   Vault SecretGet, GCP AccessSecretVersion). Kept as a legacy alias.
#
# DETECTION (Blue Team):
#   Same as get_secrets — AWS secretsmanager:GetSecretValue, Azure Key
#   Vault data-plane SecretGet, GCP SecretManager AccessSecretVersion.
#
# SAFE:      Yes
# ================================================================

from __future__ import annotations

from typing import Any

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import Parameter, technique
from quantum_mechanic.techniques.collection.get_secrets import (
    LOOT_ITEMS_KEY,
    LOOT_SCHEMA,
    run_secret_collection,
)


@technique(
    technique_id="collection/get_keyvault_secrets",
    tactic="collection",
    mitre_id="T1555.006",
    providers=["aws", "azure", "gcp", "oci"],
    severity="high",
    safe=True,
    description=(
        "DEPRECATED — use collection/get_secrets. Legacy compatibility alias that "
        "delegates to the canonical cross-provider secret-retrieval handler."
    ),
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
    parameters=[
        Parameter("target", "A specific vault or manager to search.", required=False),
        Parameter("secret_name", "A specific secret name to retrieve.", required=False),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Emit a deprecation warning, then delegate to the canonical get_secrets handler."""
    ctx.warn(
        "collection/get_keyvault_secrets is deprecated and will be removed in a "
        "future release; use collection/get_secrets instead."
    )
    return run_secret_collection(ctx)
