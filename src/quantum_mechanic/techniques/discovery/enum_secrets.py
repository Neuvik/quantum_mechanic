# ================================================================
# TECHNIQUE: discovery/enum_secrets
# ----------------------------------------------------------------
# TACTIC:    Discovery (TA0007)
# ATT&CK:    T1580 — Cloud Infrastructure Discovery
#
# PURPOSE:
#   Identify secret-store inventory across the cloud environment.
#   These systems hold retrievable credentials, API keys,
#   connection strings, and other high-value application secrets.
#
# PROVIDERS: aws, azure, gcp, oci
#
# HOW IT WORKS:
#   AWS   — Enumerates AWS Secrets Manager secrets across accessible regions.
#   Azure — Enumerates Key Vault secrets across subscriptions: discovers
#           vaults with KeyVaultManagementClient.vaults.list, then lists
#           secret properties via SecretClient.list_properties_of_secrets
#           (names/metadata only — never get_secret).
#   GCP   — Enumerates Secret Manager secrets across accessible projects
#           using Resource Manager project discovery plus the
#           SecretManagerServiceClient control plane. This is inventory
#           only; secret values are retrieved by collection techniques.
#   OCI   — Enumerates Vault secrets across compartments via
#           VaultsClient.list_secrets (secret summaries only; bundle
#           contents are retrieved by collection techniques).
#
# DETECTION (Blue Team):
#   AWS CloudTrail: secretsmanager:ListSecrets.
#   Azure Key Vault AuditEvent: SecretList from list_properties_of_secrets,
#     plus Microsoft.KeyVault/vaults read for vault discovery.
#   GCP Cloud Audit Logs: SecretManagerService.ListSecrets.
#   OCI Audit: Vault ListSecrets.
#   Lists secret NAMES/metadata only (not values). Alert on bulk ListSecrets
#   by an unusual principal — the value-retrieval follow-on is get_secrets
#   (T1555.006).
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
    from google.cloud import resourcemanager_v3, secretmanager
except ImportError:
    resourcemanager_v3 = None  # type: ignore[assignment]
    secretmanager = None  # type: ignore[assignment]

LOOT_ITEMS_KEY = "secrets"
LOOT_SCHEMA = [
    ("scope", "Scope", "dim"),
    ("name", "Secret Name", "bold cyan"),
    ("backend", "Backend", "white"),
    ("uri", "Resource Name", "dim"),
]


@technique(
    technique_id="discovery/enum_secrets",
    tactic="discovery",
    mitre_id="T1580",
    providers=["aws", "azure", "gcp", "oci"],
    severity="info",
    safe=True,
    description=(
        "Enumerate secret-store inventory across AWS Secrets Manager, "
        "Azure Key Vault, GCP Secret Manager, and OCI Vault."
    ),
    loot_schema=LOOT_SCHEMA,
    loot_items_key=LOOT_ITEMS_KEY,
    parameters=[
        Parameter("target", "A specific secret name to identify.", required=False),
    ],
)
def execute(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate secret-store inventory for the active provider."""
    if ctx.provider_name == "aws":
        return _aws(ctx)
    if ctx.provider_name == "azure":
        return _azure(ctx)
    if ctx.provider_name == "gcp":
        return _gcp(ctx)
    if ctx.provider_name == "oci":
        return _oci(ctx)

    return {"error": f"Provider {ctx.provider_name} not implemented.", "secrets": []}


def _aws(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate AWS Secrets Manager inventory across accessible regions."""
    target = ctx.get_param("target")
    session = ctx.session
    secrets: list[dict[str, Any]] = []

    try:
        regions = session.get_available_regions("secretsmanager")
    except Exception:
        regions = [getattr(session, "region_name", None) or "us-east-1"]

    for region in sorted(set(regions)):
        try:
            client = session.client("secretsmanager", region_name=region)
            next_token = None
            while True:
                kwargs = {"NextToken": next_token} if next_token else {}
                response = client.list_secrets(**kwargs)
                for secret in response.get("SecretList", []):
                    name = secret.get("Name")
                    arn = secret.get("ARN", "")
                    if not name:
                        continue
                    if target and target not in {name, arn}:
                        continue

                    secrets.append(
                        {
                            "scope": region,
                            "name": name,
                            "backend": "Secrets Manager",
                            "uri": arn,
                        }
                    )

                next_token = response.get("NextToken")
                if not next_token:
                    break
        except Exception as e:
            ctx.warn(f"Failed to list Secrets Manager inventory in region {region}: {e}")

    return {
        "provider": "aws",
        "secrets": secrets,
        "total": len(secrets),
    }


def _gcp(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate GCP Secret Manager inventory across accessible projects."""
    if secretmanager is None or resourcemanager_v3 is None:
        return {
            "error": (
                "google-cloud-secret-manager or google-cloud-resource-manager "
                "package is not installed."
            ),
            "secrets": [],
        }

    target = ctx.get_param("target")
    whoami_res = ctx.whoami()
    projects: list[str] = []
    secrets: list[dict[str, Any]] = []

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
            "secrets": [],
        }

    client = secretmanager.SecretManagerServiceClient(credentials=ctx.session)

    for project_id in sorted(set(projects)):
        try:
            for secret in client.list_secrets(request={"parent": f"projects/{project_id}"}):
                name = secret.name.split("/")[-1]
                if target and name != target:
                    continue

                replication = "unknown"
                replication_cfg = getattr(secret, "replication", None)
                if replication_cfg is not None:
                    if getattr(replication_cfg, "automatic", None) is not None:
                        replication = "automatic"
                    elif getattr(replication_cfg, "user_managed", None) is not None:
                        replication = "user-managed"

                secrets.append(
                    {
                        "scope": project_id,
                        "name": name,
                        "backend": f"Secret Manager ({replication})",
                        "uri": secret.name,
                    }
                )
        except Exception as e:
            ctx.warn(f"Failed to list Secret Manager secrets in project {project_id}: {e}")

    return {
        "provider": "gcp",
        "secrets": secrets,
        "total": len(secrets),
    }


def _azure(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate Azure Key Vault secret inventory across subscriptions.

    ctx.session is an Azure credential object, matching the collection
    get_secrets Key Vault contract. This lists secret properties only — it
    never calls SecretClient.get_secret, so no secret values are retrieved.
    """
    try:
        from azure.keyvault.secrets import SecretClient
        from azure.mgmt.keyvault import KeyVaultManagementClient
        from azure.mgmt.subscription import SubscriptionClient
    except ImportError:
        return {
            "error": "azure-mgmt-keyvault or azure-keyvault-secrets not installed.",
            "secrets": [],
        }

    target = ctx.get_param("target")
    cred = ctx.session
    secrets: list[dict[str, Any]] = []

    vaults: list[tuple[str, str]] = []
    try:
        sub_client = SubscriptionClient(cred)
        for sub in sub_client.subscriptions.list():
            try:
                kv_client = KeyVaultManagementClient(cred, sub.subscription_id)
                for vault in kv_client.vaults.list():
                    full_vault = vault
                    if not getattr(vault, "properties", None) or not getattr(
                        vault.properties, "vault_uri", None
                    ):
                        try:
                            rg = vault.id.split("/")[4]
                            full_vault = kv_client.vaults.get(rg, vault.name)
                        except Exception as e:
                            ctx.warn(f"Failed to get properties for vault {vault.name}: {e}")
                            continue
                    vaults.append((full_vault.name, full_vault.properties.vault_uri))
            except Exception as e:
                ctx.warn(f"Failed to list vaults in sub {sub.subscription_id}: {e}")
    except Exception as e:
        ctx.warn(f"Key Vault discovery failed: {e}")

    for vault_name, vault_uri in vaults:
        try:
            client = SecretClient(vault_url=vault_uri, credential=cred)
            for prop in client.list_properties_of_secrets():
                if target and target != prop.name:
                    continue
                secrets.append(
                    {
                        "scope": vault_name,
                        "name": prop.name,
                        "backend": "Key Vault",
                        "uri": getattr(prop, "id", ""),
                    }
                )
        except Exception as e:
            ctx.warn(f"Failed to list secrets in vault {vault_name}: {e}")

    return {
        "provider": "azure",
        "secrets": secrets,
        "total": len(secrets),
    }


def _oci(ctx: ExecutionContext) -> dict[str, Any]:
    """Enumerate OCI Vault secret inventory across compartments.

    ctx.session is a dict with 'config' and optionally 'signer' keys, matching
    the OCI provider's authenticate() contract (same as enum_compute). This
    lists secret summaries only — it never constructs a SecretsClient or calls
    get_secret_bundle, so no secret contents are retrieved.
    """
    try:
        import oci
    except ImportError:
        return {
            "provider": "oci",
            "secrets": [],
            "total": 0,
            "note": "oci not installed.",
        }

    target = ctx.get_param("target")
    secrets: list[dict[str, Any]] = []

    try:
        config = ctx.session["config"]
        signer = ctx.session.get("signer")
        client_kwargs = {"config": {}, "signer": signer} if signer else {"config": config}
        identity = oci.identity.IdentityClient(**client_kwargs)
        vaults = oci.vault.VaultsClient(**client_kwargs)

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
                summaries = vaults.list_secrets(compartment_id=cid).data
            except Exception as e:
                ctx.warn(f"OCI list_secrets in compartment {cid} failed: {e}")
                continue
            for summary in summaries:
                if getattr(summary, "lifecycle_state", None) in (
                    "DELETED",
                    "DELETING",
                    "PENDING_DELETION",
                ):
                    continue
                sname = summary.secret_name
                if target and target != sname:
                    continue
                secrets.append(
                    {
                        "scope": cid,
                        "name": sname,
                        "backend": "OCI Vault",
                        "uri": getattr(summary, "id", ""),
                    }
                )
    except Exception as e:
        ctx.warn(f"OCI Vault enumeration failed: {e}")

    return {
        "provider": "oci",
        "secrets": secrets,
        "total": len(secrets),
    }
