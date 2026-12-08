# ================================================================
# TECHNIQUE: discovery/entra_enum_ca_policy
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1518.001 — Security Software Discovery
#            (closest fit; Conditional Access has no exact ATT&CK technique)
#
# PURPOSE:   Thin alias for the single-policy mode of
#            entra_enum_conditional_access_policies. Fetches and
#            renders one Conditional Access policy in full detail by
#            --name or --id. Kept for backward compatibility; the
#            logic now lives in the merged technique (ATK-2).
#
# PROVIDERS: Entra
#
# HOW IT WORKS:
#   Delegates to entra_enum_conditional_access_policies.execute with
#   the --id / --name selector, which GETs /policies/{id} directly
#   or lists all and matches displayName (case-insensitive substring).
#
# DETECTION (Blue Team):
#   Entra — Graph Audit Logs:
#     microsoft.graph/identity/conditionalAccess/policies/read
#   Volume is low (single policy fetch) so this is unlikely to
#   trigger blue-team enumeration alarms.
#
# OPSEC:     LOW — Single Graph GET.
# SAFE:      Yes — read-only.
# ================================================================

from __future__ import annotations

from typing import Any

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import Parameter, ParameterType, technique
from quantum_mechanic.techniques.discovery.entra_enum_conditional_access_policies import (
    _format_ca_policy,
    _single_policy_run,
)


@technique(
    technique_id="discovery/entra_enum_ca_policy",
    tactic="discovery",
    mitre_id="T1518.001",
    providers=["entra"],
    severity="info",
    safe=True,
    description=(
        "Alias — fetch a single Conditional Access policy by name or id and render "
        "it in full detail. Delegates to entra_enum_conditional_access_policies."
    ),
    formatter=_format_ca_policy,
    parameters=[
        Parameter(
            "id",
            "Object ID of the CA policy to fetch.",
            required=False,
            type=ParameterType.STRING,
        ),
        Parameter(
            "name",
            "Display name (case-insensitive substring) of the CA policy to fetch.",
            required=False,
            type=ParameterType.STRING,
        ),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Fetch a single CA policy by --id or --name (detail view).

    Delegates to the shared _single_policy_run in the merged technique's module.
    Results persist under THIS technique's id (its own loot/evidence surface),
    so a single-policy fetch never displaces the list technique's full-list loot.
    """
    policy_id = ctx.get_param("id")
    name_query = ctx.get_param("name")
    if not policy_id and not name_query:
        return {"status": "error", "error": "Either --id or --name is required."}
    return _single_policy_run(ctx, policy_id, name_query)
