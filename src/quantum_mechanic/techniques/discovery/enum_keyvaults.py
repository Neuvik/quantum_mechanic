# ================================================================
# TECHNIQUE: discovery/enum_keyvaults
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1580 — Cloud Infrastructure Discovery
#
# PURPOSE:
#   Identify key-management infrastructure across the cloud
#   environment. These systems define cryptographic trust
#   boundaries, hold keys, and often gate access to secret
#   material or encrypted data.
#
# PROVIDERS: aws, azure, gcp, oci
#
# HOW IT WORKS:
#   AWS   — Enumerates KMS keys and aliases across accessible regions using
#           list_aliases, list_keys, and describe_key.
#   Azure — Requires Microsoft.KeyVault/vaults/read. Enumerates Key Vaults
#           across all accessible subscriptions using
#           KeyVaultManagementClient. Identifies whether the vault uses RBAC
#           or Access Policies.
#   GCP   — Enumerates Cloud KMS key rings across accessible projects using
#           Resource Manager project discovery and KeyManagementServiceClient.
#   OCI   — Enumerates KMS vaults (crypto key containers) across compartments
#           using KmsVaultClient.list_vaults, with a best-effort per-vault key
#           count via KmsManagementClient.list_keys. (The OCI Vault/Secrets
#           service is a separate surface, covered by enum_secrets.)
#
# DETECTION (Blue Team):
#   AWS CloudTrail: kms:ListAliases, kms:ListKeys, kms:DescribeKey.
#   Azure Activity Log: Microsoft.KeyVault/vaults/read.
#   GCP Cloud Audit Logs: KeyManagementService ListKeyRings/ListCryptoKeys.
#   OCI Audit: KMS ListVaults / ListKeys.
#   Inventory reads of the key-management surface (keys/vaults, not secret
#   values). Alert on broad cross-region/subscription KMS enumeration.
#
# SAFE:      Yes
# ================================================================

from __future__ import annotations

import logging
from typing import Any

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.core.technique import Parameter, technique

logger = logging.getLogger(__name__)

try:
    from google.cloud import kms_v1, resourcemanager_v3
except ImportError:
    kms_v1 = None  # type: ignore[assignment]
    resourcemanager_v3 = None  # type: ignore[assignment]

# ----------------------------------------------------------------
# Loot schema — Declarative table mapping
# ----------------------------------------------------------------
LOOT_ITEMS_KEY = "vaults"
LOOT_SCHEMA = [
    ("name", "Vault Name", "bold cyan"),
    ("location", "Location", "dim"),
    ("public_access", "Public Access", "yellow"),
    ("auth_model", "Auth Model", "white"),
    ("uri", "Vault URI", "dim"),
]


@technique(
    technique_id="discovery/enum_keyvaults",
    tactic="discovery",
    mitre_id="T1580",
    providers=["aws", "azure", "gcp", "oci"],
    severity="info",
    safe=True,
    description="Enumerate key-management infrastructure such as KMS and Key Vaults.",
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
    parameters=[
        Parameter("target", "A specific vault name to identify.", required=False),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate key-management infrastructure for the active provider."""
    if ctx.provider_name == "aws":
        return _aws(ctx)
    if ctx.provider_name == "azure":
        return _azure(ctx)
    if ctx.provider_name == "gcp":
        return _gcp(ctx)
    if ctx.provider_name == "oci":
        return _oci(ctx)

    return {"error": f"Provider {ctx.provider_name} not implemented.", "vaults": []}


def _aws(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate AWS KMS keys and aliases across accessible regions."""
    target = ctx.get_param("target")
    session = ctx.session
    vaults: list[dict[str, Any]] = []

    try:
        regions = session.get_available_regions("kms")
    except Exception:
        regions = [getattr(session, "region_name", None) or "us-east-1"]

    for region in sorted(set(regions)):
        try:
            kms = session.client("kms", region_name=region)
            aliases_by_key: dict[str, list[str]] = {}

            marker = None
            while True:
                kwargs = {"Marker": marker} if marker else {}
                alias_resp = kms.list_aliases(**kwargs)
                for alias in alias_resp.get("Aliases", []):
                    key_id = alias.get("TargetKeyId")
                    alias_name = alias.get("AliasName")
                    if key_id and alias_name:
                        aliases_by_key.setdefault(key_id, []).append(alias_name)
                if not alias_resp.get("Truncated"):
                    break
                marker = alias_resp.get("NextMarker")

            marker = None
            while True:
                kwargs = {"Marker": marker} if marker else {}
                key_resp = kms.list_keys(**kwargs)
                for entry in key_resp.get("Keys", []):
                    key_id = entry.get("KeyId")
                    if not key_id:
                        continue

                    metadata = kms.describe_key(KeyId=key_id).get("KeyMetadata", {})
                    alias_names = aliases_by_key.get(key_id, [])
                    display_name = alias_names[0] if alias_names else key_id
                    arn = metadata.get("Arn", "")

                    if target and target not in {display_name, key_id, arn}:
                        continue

                    vaults.append(
                        {
                            "name": display_name,
                            "location": region,
                            "public_access": "Private API",
                            "auth_model": "IAM + Key Policy",
                            "uri": arn,
                            "key_id": key_id,
                            "aliases": alias_names,
                        }
                    )
                if not key_resp.get("Truncated"):
                    break
                marker = key_resp.get("NextMarker")
        except Exception as e:
            ctx.warn(f"Failed to list KMS keys in region {region}: {e}")

    return {
        "provider": "aws",
        "vaults": vaults,
        "total": len(vaults),
    }


def _azure(ctx: ExecutionContext) -> dict[str, Any]:
    """
    Requires Microsoft.KeyVault/vaults/read.
    """
    try:
        from azure.mgmt.keyvault import KeyVaultManagementClient
        from azure.mgmt.subscription import SubscriptionClient
    except ImportError:
        return {"error": "azure-mgmt-keyvault not installed.", "vaults": []}

    target = ctx.get_param("target")
    cred = ctx.session
    vaults = []

    try:
        sub_client = SubscriptionClient(cred)
        subscriptions = [s.subscription_id for s in sub_client.subscriptions.list()]
    except Exception as e:
        return {"error": f"Failed to list subscriptions: {e}", "vaults": []}

    for sub_id in subscriptions:
        try:
            kv_client = KeyVaultManagementClient(cred, sub_id)
            for vault in kv_client.vaults.list():
                if target and vault.name != target:
                    continue

                # Extract interesting security properties
                # Note: list() might return a partial object, we may need get() for full props
                full_vault = vault
                if not getattr(vault, "properties", None) or not getattr(
                    vault.properties, "vault_uri", None
                ):
                    try:
                        # Extract RG from ID: /subscriptions/.../resourceGroups/{RG}/...
                        rg = vault.id.split("/")[4]
                        full_vault = kv_client.vaults.get(rg, vault.name)
                    except Exception as e:
                        logger.debug(
                            "Failed to get full vault properties for %s: %s",
                            vault.name,
                            e,
                        )

                props = getattr(full_vault, "properties", None)
                public_access = "Enabled"
                auth_model = "Access Policy"
                uri = ""

                if props:
                    if hasattr(props, "public_network_access"):
                        public_access = props.public_network_access or "Enabled"
                    if getattr(props, "enable_rbac_authorization", False):
                        auth_model = "Azure RBAC"
                    uri = getattr(props, "vault_uri", "")

                vaults.append(
                    {
                        "name": vault.name,
                        "location": vault.location,
                        "public_access": public_access,
                        "auth_model": auth_model,
                        "uri": uri,
                        "subscription_id": sub_id,
                    }
                )
        except Exception as e:
            ctx.warn(f"Failed to list vaults in subscription {sub_id}: {e}")

    return {"provider": "azure", "vaults": vaults, "total": len(vaults)}


def _gcp(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate Cloud KMS key rings across accessible GCP projects."""
    if kms_v1 is None or resourcemanager_v3 is None:
        return {
            "error": "google-cloud-kms or google-cloud-resource-manager package is not installed.",
            "vaults": [],
        }

    target = ctx.get_param("target")
    whoami_res = ctx.whoami()
    projects: list[str] = []
    vaults: list[dict[str, Any]] = []

    try:
        project_client = resourcemanager_v3.ProjectsClient(credentials=ctx.session)
        for project in project_client.search_projects():
            if getattr(project, "project_id", None):
                projects.append(project.project_id)
    except Exception as e:
        ctx.warn(f"Could not list projects via Resource Manager: {e}")

    if not projects and whoami_res.account_id and whoami_res.account_id != "unknown":
        projects.append(whoami_res.account_id)

    if not projects:
        return {
            "error": "No projects found and no default project available.",
            "vaults": [],
        }

    client = kms_v1.KeyManagementServiceClient(credentials=ctx.session)

    for project_id in sorted(set(projects)):
        try:
            for key_ring in client.list_key_rings(
                request={"parent": f"projects/{project_id}/locations/-"}
            ):
                name = key_ring.name.split("/")[-1]
                if target and name != target:
                    continue

                location = "unknown"
                parts = key_ring.name.split("/")
                if "locations" in parts:
                    location = parts[parts.index("locations") + 1]

                vaults.append(
                    {
                        "name": name,
                        "location": location,
                        "public_access": "Private API",
                        "auth_model": "IAM",
                        "uri": key_ring.name,
                        "project_id": project_id,
                    }
                )
        except Exception as e:
            ctx.warn(f"Failed to list Cloud KMS key rings in project {project_id}: {e}")

    return {
        "provider": "gcp",
        "vaults": vaults,
        "total": len(vaults),
    }


def _oci(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate OCI KMS vaults (crypto key containers) across compartments.

    Lists key-management *vaults* via KmsVaultClient.list_vaults. This is the OCI
    Key Management service (crypto key containers / keys), not the OCI
    Vault/Secrets service (secret material), which enum_secrets covers. A
    best-effort per-vault key count is attached via KmsManagementClient when the
    vault exposes a management endpoint; a key-count failure never drops the
    vault row.

    ctx.session is a dict with 'config' and optionally 'signer' keys, matching
    the OCI provider's authenticate() return value (same contract as
    collection/get_secrets._oci).
    """
    try:
        import oci
    except ImportError:
        return {"provider": "oci", "vaults": [], "note": "oci not installed."}

    target = ctx.get_param("target")
    vaults: list[dict[str, Any]] = []

    try:
        config = ctx.session["config"]
        signer = ctx.session.get("signer")
        client_kwargs = {"config": {}, "signer": signer} if signer else {"config": config}
        identity = oci.identity.IdentityClient(**client_kwargs)
        kms_vault = oci.key_management.KmsVaultClient(**client_kwargs)

        tenancy_id = config.get("tenancy")
        compartment_ids = [tenancy_id] if tenancy_id else []
        try:
            compartment_ids += [
                c.id
                for c in identity.list_compartments(
                    tenancy_id, compartment_id_in_subtree=True
                ).data
            ]
        except Exception as e:
            ctx.warn(f"OCI list_compartments failed: {e}")

        for cid in compartment_ids:
            try:
                summaries = kms_vault.list_vaults(compartment_id=cid).data
            except Exception as e:
                ctx.warn(f"OCI list_vaults in compartment {cid} failed: {e}")
                continue
            for summary in summaries:
                if getattr(summary, "lifecycle_state", None) in (
                    "DELETED",
                    "DELETING",
                    "PENDING_DELETION",
                    "SCHEDULING_DELETION",
                ):
                    continue
                if target and target != summary.display_name:
                    continue

                row: dict[str, Any] = {
                    "name": summary.display_name,
                    "location": config.get("region", "unknown"),
                    "public_access": "Private API",
                    "auth_model": "IAM",
                    "uri": summary.id,
                    "vault_type": getattr(summary, "vault_type", None),
                    "compartment_id": cid,
                }

                # Best-effort key count — must never drop the vault row.
                mgmt_endpoint = getattr(summary, "management_endpoint", None)
                if mgmt_endpoint:
                    try:
                        mgmt = oci.key_management.KmsManagementClient(
                            service_endpoint=mgmt_endpoint, **client_kwargs
                        )
                        keys = mgmt.list_keys(compartment_id=cid).data
                        row["key_count"] = len(keys)
                    except Exception as e:
                        logger.debug(
                            "OCI list_keys for vault %s failed: %s",
                            summary.display_name,
                            e,
                        )

                vaults.append(row)
    except Exception as e:
        ctx.warn(f"OCI KMS vault enumeration failed: {e}")

    return {"provider": "oci", "vaults": vaults, "total": len(vaults)}
