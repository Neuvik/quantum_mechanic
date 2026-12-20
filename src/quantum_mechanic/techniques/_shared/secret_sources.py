# ================================================================
# MODULE: quantum_mechanic.techniques._shared.secret_sources
# ----------------------------------------------------------------
# PURPOSE:   Pure, read-only collectors for the many secondary places
#            cloud secrets hide (beyond the dedicated secret managers):
#            SSM Parameter Store, Lambda/ECS env, EC2 user-data,
#            CloudFormation, app settings, instance metadata, etc.
#            Reused by collection/get_secrets (value rows) and, for
#            Lambda env, by credential_access/serverless_env_harvest
#            (finding emission) so the harvest logic lives in one place.
#
#            SAFETY: every function here is a pure read (list/get/
#            describe). Nothing creates, mutates, executes, or sends.
#            See docs/design/2026-11-28-get-secrets-key-derivation.md.
# ================================================================

from __future__ import annotations

import base64
import logging
from typing import Any

logger = logging.getLogger(__name__)

# A secret row: {"vault": <source label>, "name": str, "value": str,
#                "content_type": <source kind>}
SecretRow = dict[str, Any]


# ----------------------------------------------------------------
# AWS — region helper
# ----------------------------------------------------------------
def aws_regions(session: Any, service: str = "ec2", override: str | None = None) -> list[str]:
    """Regions for a service. `override` pins to a single region (operator-scoped)."""
    if override:
        return [override]
    try:
        regions = session.get_available_regions(service)
        if regions:
            return sorted(set(regions))
    except Exception as e:  # pragma: no cover - defensive
        logger.debug("get_available_regions(%s) failed: %s", service, e)
    region = getattr(session, "region_name", None) or "us-east-1"
    return [region]


# ----------------------------------------------------------------
# AWS — Lambda environment variables (SHARED with serverless_env_harvest)
# ----------------------------------------------------------------
def collect_lambda_env(session: Any, regions: list[str]) -> list[dict[str, Any]]:
    """Pure: list Lambda functions across the given regions, returning env blocks.

    Returns [{"function": str, "region": str, "env": {k: v}}] for every
    function that declares environment variables. No findings, no rows —
    callers map this into whatever shape they need (get_secrets rows or
    serverless_env_harvest findings) and supply their own region list, so
    the harvest logic lives in one place without changing either caller's
    region-discovery behaviour.
    """
    out: list[dict[str, Any]] = []
    for region in regions:
        try:
            client = session.client("lambda", region_name=region)
            paginator = client.get_paginator("list_functions")
            for page in paginator.paginate():
                for fn in page.get("Functions", []):
                    env = (fn.get("Environment", {}) or {}).get("Variables", {}) or {}
                    if env:
                        out.append(
                            {
                                "function": fn.get("FunctionName"),
                                "region": region,
                                "env": env,
                            }
                        )
        except Exception as e:
            logger.debug("lambda list_functions failed in %s: %s", region, e)
    return out


def aws_lambda_env(ctx: Any) -> list[SecretRow]:
    """get_secrets rows from Lambda env vars (one row per variable)."""
    rows: list[SecretRow] = []
    for fn in collect_lambda_env(ctx.session, aws_regions(ctx.session, "lambda", ctx.get_param("region"))):
        for key, value in fn["env"].items():
            rows.append(
                {
                    "vault": f"lambda-env:{fn['function']}@{fn['region']}",
                    "name": key,
                    "value": value,
                    "content_type": "lambda-env",
                }
            )
    return rows


# ----------------------------------------------------------------
# AWS — SSM Parameter Store (SecureString decrypted)
# ----------------------------------------------------------------
def aws_ssm_parameters(ctx: Any) -> list[SecretRow]:
    """Read SSM parameters (WithDecryption) across regions."""
    rows: list[SecretRow] = []
    for region in aws_regions(ctx.session, "ssm", ctx.get_param("region")):
        try:
            client = ctx.session.client("ssm", region_name=region)
            paginator = client.get_paginator("get_parameters_by_path")
            for page in paginator.paginate(
                Path="/", Recursive=True, WithDecryption=True
            ):
                for param in page.get("Parameters", []):
                    name = param.get("Name")
                    if not name:
                        continue
                    rows.append(
                        {
                            "vault": f"ssm:{region}",
                            "name": name,
                            "value": param.get("Value", ""),
                            "content_type": f"ssm-{(param.get('Type') or 'String').lower()}",
                        }
                    )
        except Exception as e:
            ctx.warn(f"SSM Parameter Store read failed in {region}: {e}")
    return rows


# ----------------------------------------------------------------
# AWS — ECS task-definition environment variables
# ----------------------------------------------------------------
def aws_ecs_task_secrets(ctx: Any) -> list[SecretRow]:
    """Read plaintext env vars baked into ECS task definitions."""
    rows: list[SecretRow] = []
    for region in aws_regions(ctx.session, "ecs", ctx.get_param("region")):
        try:
            client = ctx.session.client("ecs", region_name=region)
            paginator = client.get_paginator("list_task_definitions")
            for page in paginator.paginate():
                for arn in page.get("taskDefinitionArns", []):
                    try:
                        td = client.describe_task_definition(taskDefinition=arn)
                    except Exception as e:
                        ctx.warn(f"describe_task_definition {arn} failed: {e}")
                        continue
                    family = td.get("taskDefinition", {}).get("family", arn.split("/")[-1])
                    for container in td.get("taskDefinition", {}).get(
                        "containerDefinitions", []
                    ):
                        cname = container.get("name", "?")
                        for env in container.get("environment", []) or []:
                            key = env.get("name")
                            if not key:
                                continue
                            rows.append(
                                {
                                    "vault": f"ecs-task:{family}/{cname}@{region}",
                                    "name": key,
                                    "value": env.get("value", ""),
                                    "content_type": "ecs-env",
                                }
                            )
        except Exception as e:
            ctx.warn(f"ECS task-definition read failed in {region}: {e}")
    return rows


# ----------------------------------------------------------------
# AWS — EC2 instance user-data
# ----------------------------------------------------------------
def aws_ec2_userdata(ctx: Any) -> list[SecretRow]:
    """Read (base64-decoded) EC2 instance user-data, where creds often hide."""
    rows: list[SecretRow] = []
    for region in aws_regions(ctx.session, "ec2", ctx.get_param("region")):
        try:
            client = ctx.session.client("ec2", region_name=region)
            paginator = client.get_paginator("describe_instances")
            for page in paginator.paginate():
                for reservation in page.get("Reservations", []):
                    for inst in reservation.get("Instances", []):
                        iid = inst.get("InstanceId")
                        if not iid:
                            continue
                        try:
                            attr = client.describe_instance_attribute(
                                InstanceId=iid, Attribute="userData"
                            )
                        except Exception as e:
                            ctx.warn(f"userData read for {iid} failed: {e}")
                            continue
                        raw = (attr.get("UserData", {}) or {}).get("Value")
                        if not raw:
                            continue
                        try:
                            decoded = base64.b64decode(raw).decode(
                                "utf-8", errors="replace"
                            )
                        except Exception:
                            decoded = "[base64-decode-failed]"
                        rows.append(
                            {
                                "vault": f"userdata:{iid}@{region}",
                                "name": "user-data",
                                "value": decoded,
                                "content_type": "ec2-userdata",
                            }
                        )
        except Exception as e:
            ctx.warn(f"EC2 user-data read failed in {region}: {e}")
    return rows


# ----------------------------------------------------------------
# AWS — CloudFormation stack parameters & outputs
# ----------------------------------------------------------------
def aws_cloudformation(ctx: Any) -> list[SecretRow]:
    """Read CloudFormation stack parameters and outputs (skips NoEcho ****)."""
    rows: list[SecretRow] = []
    for region in aws_regions(ctx.session, "cloudformation", ctx.get_param("region")):
        try:
            client = ctx.session.client("cloudformation", region_name=region)
            paginator = client.get_paginator("describe_stacks")
            for page in paginator.paginate():
                for stack in page.get("Stacks", []):
                    sname = stack.get("StackName", "?")
                    for param in stack.get("Parameters", []) or []:
                        value = param.get("ParameterValue", "")
                        if value == "****":  # NoEcho — not readable
                            continue
                        rows.append(
                            {
                                "vault": f"cfn-param:{sname}@{region}",
                                "name": param.get("ParameterKey", "?"),
                                "value": value,
                                "content_type": "cfn-parameter",
                            }
                        )
                    for out in stack.get("Outputs", []) or []:
                        rows.append(
                            {
                                "vault": f"cfn-output:{sname}@{region}",
                                "name": out.get("OutputKey", "?"),
                                "value": out.get("OutputValue", ""),
                                "content_type": "cfn-output",
                            }
                        )
        except Exception as e:
            ctx.warn(f"CloudFormation read failed in {region}: {e}")
    return rows


# ----------------------------------------------------------------
# Azure — helpers
# ----------------------------------------------------------------
def _rg_from_id(resource_id: str | None) -> str:
    """Extract the resourceGroups segment from an ARM resource id."""
    parts = (resource_id or "").split("/")
    try:
        return parts[parts.index("resourceGroups") + 1]
    except (ValueError, IndexError):
        return parts[4] if len(parts) > 4 else ""


def azure_subscriptions(ctx: Any) -> list[str]:
    """List subscription ids for the active Azure credential (best-effort)."""
    try:
        from azure.mgmt.subscription import SubscriptionClient
    except ImportError:
        ctx.warn("azure-mgmt-subscription not installed; cannot enumerate subscriptions")
        return []
    try:
        client = SubscriptionClient(ctx.session)
        return [s.subscription_id for s in client.subscriptions.list() if s.subscription_id]
    except Exception as e:
        ctx.warn(f"Failed to list Azure subscriptions: {e}")
        return []


# ----------------------------------------------------------------
# Azure — App Service / Function app settings + connection strings
# ----------------------------------------------------------------
def azure_app_settings(ctx: Any) -> list[SecretRow]:
    """Read App Service / Function app application settings + connection strings."""
    rows: list[SecretRow] = []
    try:
        from azure.mgmt.web import WebSiteManagementClient
    except ImportError:
        ctx.warn("azure-mgmt-web not installed; skipping app settings")
        return rows

    cred = ctx.session
    for sub_id in azure_subscriptions(ctx):
        try:
            web = WebSiteManagementClient(cred, sub_id)
            for site in web.web_apps.list():
                name = site.name
                rg = _rg_from_id(site.id)
                if not name or not rg:
                    continue
                kind = "functionapp" if "function" in (site.kind or "").lower() else "appservice"
                try:
                    settings = web.web_apps.list_application_settings(rg, name)
                    for key, value in (settings.properties or {}).items():
                        rows.append(
                            {
                                "vault": f"appsettings:{name}",
                                "name": key,
                                "value": value,
                                "content_type": f"azure-{kind}-setting",
                            }
                        )
                except Exception as e:
                    ctx.warn(f"app settings for {name}: {e}")
                try:
                    conns = web.web_apps.list_connection_strings(rg, name)
                    for key, conn in (conns.properties or {}).items():
                        value = getattr(conn, "value", None)
                        if value is None and isinstance(conn, dict):
                            value = conn.get("value")
                        rows.append(
                            {
                                "vault": f"connstr:{name}",
                                "name": key,
                                "value": value if value is not None else "",
                                "content_type": "azure-connection-string",
                            }
                        )
                except Exception as e:
                    ctx.warn(f"connection strings for {name}: {e}")
        except Exception as e:
            ctx.warn(f"Web apps in subscription {sub_id}: {e}")
    return rows


# ----------------------------------------------------------------
# Azure — Automation account variables (non-encrypted values only)
# ----------------------------------------------------------------
def azure_automation_variables(ctx: Any) -> list[SecretRow]:
    """Read Automation account variables (encrypted values are not returned)."""
    rows: list[SecretRow] = []
    try:
        from azure.mgmt.automation import AutomationClient
    except ImportError:
        ctx.warn("azure-mgmt-automation not installed; skipping automation variables")
        return rows

    cred = ctx.session
    for sub_id in azure_subscriptions(ctx):
        try:
            auto = AutomationClient(cred, sub_id)
            for acct in auto.automation_account.list():
                rg = _rg_from_id(acct.id)
                if not acct.name or not rg:
                    continue
                try:
                    for var in auto.variable.list_by_automation_account(rg, acct.name):
                        if getattr(var, "is_encrypted", False):
                            continue  # value is withheld by the API for encrypted vars
                        rows.append(
                            {
                                "vault": f"automation:{acct.name}",
                                "name": var.name,
                                "value": var.value if var.value is not None else "",
                                "content_type": "azure-automation-variable",
                            }
                        )
                except Exception as e:
                    ctx.warn(f"automation variables for {acct.name}: {e}")
        except Exception as e:
            ctx.warn(f"Automation accounts in subscription {sub_id}: {e}")
    return rows


# ----------------------------------------------------------------
# GCP — GCE instance + project metadata (startup-script etc.)
# ----------------------------------------------------------------
# The GCP collectors take an explicit `projects` list rather than discovering
# it themselves: get_secrets owns project discovery (via its own patchable
# resourcemanager_v3 import) and passes the result to every GCP source.
def gcp_instance_metadata(ctx: Any, projects: list[str]) -> list[SecretRow]:
    """Read GCE instance (and project-wide) metadata, where startup scripts live."""
    rows: list[SecretRow] = []
    try:
        from google.cloud import compute_v1
    except ImportError:
        ctx.warn("google-cloud-compute not installed; skipping GCE metadata")
        return rows

    for project in projects:
        try:
            instances = compute_v1.InstancesClient(credentials=ctx.session)
            for _zone, scoped in instances.aggregated_list(project=project):
                for inst in getattr(scoped, "instances", None) or []:
                    md = getattr(inst, "metadata", None)
                    for item in getattr(md, "items", None) or []:
                        rows.append(
                            {
                                "vault": f"gce-metadata:{inst.name}@{project}",
                                "name": item.key,
                                "value": item.value or "",
                                "content_type": "gce-metadata",
                            }
                        )
        except Exception as e:
            ctx.warn(f"GCE instance metadata read failed in {project}: {e}")

        try:
            projects_client = compute_v1.ProjectsClient(credentials=ctx.session)
            common = getattr(projects_client.get(project=project), "common_instance_metadata", None)
            for item in getattr(common, "items", None) or []:
                rows.append(
                    {
                        "vault": f"gce-metadata:project@{project}",
                        "name": item.key,
                        "value": item.value or "",
                        "content_type": "gce-project-metadata",
                    }
                )
        except Exception as e:
            ctx.warn(f"GCE project metadata read failed in {project}: {e}")
    return rows


# ----------------------------------------------------------------
# GCP — Cloud Functions environment variables
# ----------------------------------------------------------------
def gcp_functions_env(ctx: Any, projects: list[str]) -> list[SecretRow]:
    """Read Cloud Functions (gen2) environment variables."""
    rows: list[SecretRow] = []
    try:
        from google.cloud import functions_v2
    except ImportError:
        ctx.warn("google-cloud-functions not installed; skipping Cloud Functions env")
        return rows

    for project in projects:
        try:
            client = functions_v2.FunctionServiceClient(credentials=ctx.session)
            for fn in client.list_functions(parent=f"projects/{project}/locations/-"):
                svc_config = getattr(fn, "service_config", None)
                env = getattr(svc_config, "environment_variables", None) or {}
                short = fn.name.split("/")[-1]
                for key, value in dict(env).items():
                    rows.append(
                        {
                            "vault": f"gcf-env:{short}@{project}",
                            "name": key,
                            "value": value,
                            "content_type": "gcf-env",
                        }
                    )
        except Exception as e:
            ctx.warn(f"Cloud Functions env read failed in {project}: {e}")
    return rows


# ----------------------------------------------------------------
# GCP — Cloud Run service environment variables
# ----------------------------------------------------------------
def gcp_run_env(ctx: Any, projects: list[str]) -> list[SecretRow]:
    """Read Cloud Run service container environment variables (plain values)."""
    rows: list[SecretRow] = []
    try:
        from google.cloud import run_v2
    except ImportError:
        ctx.warn("google-cloud-run not installed; skipping Cloud Run env")
        return rows

    for project in projects:
        try:
            client = run_v2.ServicesClient(credentials=ctx.session)
            for svc in client.list_services(parent=f"projects/{project}/locations/-"):
                template = getattr(svc, "template", None)
                short = svc.name.split("/")[-1]
                for container in getattr(template, "containers", None) or []:
                    for env in getattr(container, "env", None) or []:
                        name = getattr(env, "name", None)
                        value = getattr(env, "value", "")
                        if name:
                            rows.append(
                                {
                                    "vault": f"run-env:{short}@{project}",
                                    "name": name,
                                    "value": value or "",
                                    "content_type": "run-env",
                                }
                            )
        except Exception as e:
            ctx.warn(f"Cloud Run env read failed in {project}: {e}")
    return rows
