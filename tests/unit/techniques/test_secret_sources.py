"""Unit tests for the shared read-only secret-source collectors (KMS-5)."""
import base64
import sys
from unittest.mock import MagicMock, patch

from quantum_mechanic.techniques._shared import secret_sources as s


def _ctx(clients: dict, regions=None):
    ctx = MagicMock()
    ctx.session.get_available_regions.return_value = regions or ["us-east-1"]
    ctx.get_param.return_value = None  # no region/sources override by default

    def _client(service, **kwargs):
        return clients.get(service, MagicMock())

    ctx.session.client.side_effect = _client
    return ctx


def _paginator(pages):
    pag = MagicMock()
    pag.paginate.return_value = pages
    client = MagicMock()
    client.get_paginator.return_value = pag
    return client


class TestAwsRegions:
    def test_returns_available_regions_sorted(self):
        session = MagicMock()
        session.get_available_regions.return_value = ["us-west-2", "us-east-1"]
        assert s.aws_regions(session, "ssm") == ["us-east-1", "us-west-2"]

    def test_falls_back_to_region_name_when_empty(self):
        session = MagicMock()
        session.get_available_regions.return_value = []
        session.region_name = "eu-west-1"
        assert s.aws_regions(session, "ssm") == ["eu-west-1"]


class TestSsm:
    def test_reads_decrypted_parameters(self):
        ssm = _paginator(
            [{"Parameters": [{"Name": "/db/pass", "Value": "s3cr3t", "Type": "SecureString"}]}]
        )
        rows = s.aws_ssm_parameters(_ctx({"ssm": ssm}))
        assert rows == [
            {
                "vault": "ssm:us-east-1",
                "name": "/db/pass",
                "value": "s3cr3t",
                "content_type": "ssm-securestring",
            }
        ]
        # must request decryption
        _, kwargs = ssm.get_paginator.return_value.paginate.call_args
        assert kwargs["WithDecryption"] is True


class TestLambdaEnv:
    def test_one_row_per_variable(self):
        lam = _paginator(
            [{"Functions": [{"FunctionName": "fn", "Environment": {"Variables": {"TOKEN": "t"}}}]}]
        )
        rows = s.aws_lambda_env(_ctx({"lambda": lam}))
        assert len(rows) == 1
        assert rows[0]["name"] == "TOKEN"
        assert rows[0]["value"] == "t"
        assert rows[0]["vault"].startswith("lambda-env:fn")

    def test_collect_lambda_env_skips_functions_without_env(self):
        lam = _paginator(
            [
                {
                    "Functions": [
                        {"FunctionName": "with", "Environment": {"Variables": {"A": "1"}}},
                        {"FunctionName": "without", "Environment": {}},
                    ]
                }
            ]
        )
        session = MagicMock()
        session.client.return_value = lam
        out = s.collect_lambda_env(session, ["us-east-1"])
        assert [f["function"] for f in out] == ["with"]


class TestEcs:
    def test_reads_container_env(self):
        ecs = _paginator([{"taskDefinitionArns": ["arn:aws:ecs:::task-definition/web:1"]}])
        ecs.describe_task_definition.return_value = {
            "taskDefinition": {
                "family": "web",
                "containerDefinitions": [
                    {"name": "app", "environment": [{"name": "API_KEY", "value": "k"}]}
                ],
            }
        }
        rows = s.aws_ecs_task_secrets(_ctx({"ecs": ecs}))
        assert rows[0]["name"] == "API_KEY"
        assert rows[0]["value"] == "k"
        assert rows[0]["content_type"] == "ecs-env"


class TestEc2UserData:
    def test_decodes_userdata(self):
        ec2 = _paginator([{"Reservations": [{"Instances": [{"InstanceId": "i-abc"}]}]}])
        ec2.describe_instance_attribute.return_value = {
            "UserData": {"Value": base64.b64encode(b"AWS_KEY=AKIAEXAMPLE").decode()}
        }
        rows = s.aws_ec2_userdata(_ctx({"ec2": ec2}))
        assert rows[0]["vault"] == "userdata:i-abc@us-east-1"
        assert "AWS_KEY=AKIAEXAMPLE" in rows[0]["value"]
        assert rows[0]["content_type"] == "ec2-userdata"

    def test_skips_instances_without_userdata(self):
        ec2 = _paginator([{"Reservations": [{"Instances": [{"InstanceId": "i-x"}]}]}])
        ec2.describe_instance_attribute.return_value = {"UserData": {}}
        assert s.aws_ec2_userdata(_ctx({"ec2": ec2})) == []


class TestCloudFormation:
    def test_reads_params_and_outputs_skipping_noecho(self):
        cfn = _paginator(
            [
                {
                    "Stacks": [
                        {
                            "StackName": "prod",
                            "Parameters": [
                                {"ParameterKey": "DbPass", "ParameterValue": "p@ss"},
                                {"ParameterKey": "Hidden", "ParameterValue": "****"},
                            ],
                            "Outputs": [{"OutputKey": "Url", "OutputValue": "https://x.example"}],
                        }
                    ]
                }
            ]
        )
        rows = s.aws_cloudformation(_ctx({"cloudformation": cfn}))
        names = {r["name"] for r in rows}
        assert names == {"DbPass", "Url"}  # NoEcho "Hidden" skipped


def _fake_sdk_module(**attrs):
    """A stand-in SDK module whose attributes resolve via `from X import Y`."""
    mod = MagicMock()
    for key, value in attrs.items():
        setattr(mod, key, value)
    return mod


class TestAzureSubscriptions:
    def test_lists_subscription_ids(self):
        sub_client = MagicMock()
        sub_client.subscriptions.list.return_value = [
            MagicMock(subscription_id="a"),
            MagicMock(subscription_id="b"),
        ]
        fake = _fake_sdk_module(SubscriptionClient=lambda *a, **k: sub_client)
        ctx = MagicMock()
        ctx.session = MagicMock()
        with patch.dict(sys.modules, {"azure.mgmt.subscription": fake}):
            assert s.azure_subscriptions(ctx) == ["a", "b"]


class TestAzureAppSettings:
    def test_reads_settings_and_connection_strings(self, monkeypatch):
        # Stub subscription enumeration so this test is isolated from the real
        # (and sometimes test-polluted) azure.mgmt.subscription module.
        monkeypatch.setattr(s, "azure_subscriptions", lambda ctx: ["sub-1"])
        site = MagicMock()
        site.name = "mysite"
        site.id = (
            "/subscriptions/sub-1/resourceGroups/RG/providers/"
            "Microsoft.Web/sites/mysite"
        )
        site.kind = "functionapp"
        web_client = MagicMock()
        web_client.web_apps.list.return_value = [site]
        web_client.web_apps.list_application_settings.return_value = MagicMock(
            properties={"API_KEY": "k"}
        )
        conn = MagicMock(value="Server=db;Pwd=p")
        web_client.web_apps.list_connection_strings.return_value = MagicMock(
            properties={"Db": conn}
        )
        fake_web = _fake_sdk_module(WebSiteManagementClient=lambda *a, **k: web_client)

        ctx = MagicMock()
        ctx.session = MagicMock()
        with patch.dict(sys.modules, {"azure.mgmt.web": fake_web}):
            rows = s.azure_app_settings(ctx)

        by_name = {r["name"]: r for r in rows}
        assert by_name["API_KEY"]["value"] == "k"
        assert by_name["API_KEY"]["content_type"] == "azure-functionapp-setting"
        assert by_name["Db"]["value"] == "Server=db;Pwd=p"
        assert by_name["Db"]["content_type"] == "azure-connection-string"


class TestAzureAutomation:
    def test_reads_plaintext_variables_skips_encrypted(self, monkeypatch):
        monkeypatch.setattr(s, "azure_subscriptions", lambda ctx: ["sub-1"])
        acct = MagicMock()
        acct.name = "auto1"
        acct.id = (
            "/subscriptions/sub-1/resourceGroups/RG/providers/"
            "Microsoft.Automation/automationAccounts/auto1"
        )
        plain = MagicMock(value='"token-value"', is_encrypted=False)
        plain.name = "ApiToken"
        enc = MagicMock(value=None, is_encrypted=True)
        enc.name = "Encrypted"
        auto_client = MagicMock()
        auto_client.automation_account.list.return_value = [acct]
        auto_client.variable.list_by_automation_account.return_value = [plain, enc]
        fake_auto = _fake_sdk_module(AutomationClient=lambda *a, **k: auto_client)

        ctx = MagicMock()
        ctx.session = MagicMock()
        with patch.dict(sys.modules, {"azure.mgmt.automation": fake_auto}):
            rows = s.azure_automation_variables(ctx)

        assert len(rows) == 1  # encrypted var withheld
        assert rows[0]["name"] == "ApiToken"
        assert rows[0]["vault"] == "automation:auto1"
        assert rows[0]["content_type"] == "azure-automation-variable"


class TestRgFromId:
    def test_extracts_resource_group(self):
        rid = "/subscriptions/x/resourceGroups/My-RG/providers/Microsoft.Web/sites/s"
        assert s._rg_from_id(rid) == "My-RG"

    def test_empty_on_garbage(self):
        assert s._rg_from_id("") == ""
        assert s._rg_from_id(None) == ""


class TestGcpInstanceMetadata:
    def test_reads_instance_and_project_metadata(self):
        item = MagicMock()
        item.key = "startup-script"
        item.value = "#!/bin/bash\nTOKEN=abc"
        inst = MagicMock()
        inst.name = "vm1"
        inst.metadata = MagicMock(items=[item])
        scoped = MagicMock(instances=[inst])
        instances_client = MagicMock()
        instances_client.aggregated_list.return_value = [("zones/us-central1-a", scoped)]

        pitem = MagicMock()
        pitem.key = "ssh-keys"
        pitem.value = "user:ssh-rsa AAAA"
        projects_client = MagicMock()
        projects_client.get.return_value = MagicMock(
            common_instance_metadata=MagicMock(items=[pitem])
        )

        ctx = MagicMock()
        ctx.session = MagicMock()
        with (
            patch("google.cloud.compute_v1.InstancesClient", lambda *a, **k: instances_client),
            patch("google.cloud.compute_v1.ProjectsClient", lambda *a, **k: projects_client),
        ):
            rows = s.gcp_instance_metadata(ctx, ["proj-1"])

        tagged = {(r["name"], r["content_type"]) for r in rows}
        assert ("startup-script", "gce-metadata") in tagged
        assert ("ssh-keys", "gce-project-metadata") in tagged


class TestGcpFunctionsEnv:
    def test_reads_environment_variables(self):
        fn = MagicMock()
        fn.name = "projects/p/locations/us/functions/myfn"
        fn.service_config = MagicMock(environment_variables={"API_KEY": "k"})
        client = MagicMock()
        client.list_functions.return_value = [fn]

        ctx = MagicMock()
        ctx.session = MagicMock()
        with patch(
            "google.cloud.functions_v2.FunctionServiceClient", lambda *a, **k: client
        ):
            rows = s.gcp_functions_env(ctx, ["p"])

        assert rows[0]["name"] == "API_KEY"
        assert rows[0]["value"] == "k"
        assert rows[0]["vault"] == "gcf-env:myfn@p"


class TestGcpRunEnv:
    def test_reads_container_env(self):
        env = MagicMock()
        env.name = "DB_URL"
        env.value = "postgres://x"
        container = MagicMock(env=[env])
        svc = MagicMock()
        svc.name = "projects/p/locations/us/services/mysvc"
        svc.template = MagicMock(containers=[container])
        client = MagicMock()
        client.list_services.return_value = [svc]

        ctx = MagicMock()
        ctx.session = MagicMock()
        with patch("google.cloud.run_v2.ServicesClient", lambda *a, **k: client):
            rows = s.gcp_run_env(ctx, ["p"])

        assert rows[0]["name"] == "DB_URL"
        assert rows[0]["value"] == "postgres://x"
        assert rows[0]["content_type"] == "run-env"
