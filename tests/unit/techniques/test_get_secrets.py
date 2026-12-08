from unittest.mock import MagicMock, patch

from quantum_mechanic.techniques.collection.get_secrets import execute


def _ctx(
    provider: str = "gcp",
    *,
    account_id: str = "proj-default",
    target: str | None = None,
    secret_name: str | None = None,
    sources: str | None = None,
) -> MagicMock:
    ctx = MagicMock()
    ctx.provider_name = provider
    ctx.session = MagicMock()

    def _get_param(name: str, default=None):
        if name == "target":
            return target
        if name == "secret_name":
            return secret_name
        if name == "sources":
            return sources
        return default

    ctx.get_param.side_effect = _get_param
    ctx.whoami.return_value = MagicMock(account_id=account_id)
    return ctx


class TestGetSecretsGCP:
    def test_unknown_provider_returns_error(self):
        result = execute(_ctx(provider="entra"))
        assert "error" in result
        assert "secrets" in result

    def test_import_guard_degrades_when_sdk_missing(self):
        """Missing Secret Manager SDK now degrades gracefully (warn + skip), not a hard error."""
        with (
            patch("quantum_mechanic.techniques.collection.get_secrets.secretmanager", None),
            patch("quantum_mechanic.techniques.collection.get_secrets.resourcemanager_v3", None),
        ):
            result = execute(_ctx(sources="secretmanager"))

        assert result["provider"] == "gcp"
        assert result["secrets"] == []
        assert result["sources"] == ["secretmanager"]

    def test_retrieves_secret_values_from_secret_manager(self):
        ctx = _ctx(secret_name="db-password", sources="secretmanager")
        mock_rm = MagicMock()
        mock_projects = mock_rm.ProjectsClient.return_value
        mock_projects.search_projects.return_value = [MagicMock(project_id="proj-1")]

        mock_secretmanager = MagicMock()
        mock_client = mock_secretmanager.SecretManagerServiceClient.return_value

        secret = MagicMock()
        secret.name = "projects/proj-1/secrets/db-password"
        secret.annotations = {"content_type": "text/plain"}
        mock_client.list_secrets.return_value = [secret]

        version = MagicMock()
        version.payload.data = b"super-secret"
        mock_client.access_secret_version.return_value = version

        with (
            patch(
                "quantum_mechanic.techniques.collection.get_secrets.resourcemanager_v3",
                mock_rm,
            ),
            patch(
                "quantum_mechanic.techniques.collection.get_secrets.secretmanager",
                mock_secretmanager,
            ),
        ):
            result = execute(ctx)

        assert result["provider"] == "gcp"
        assert result["count"] == 1
        assert result["secrets"][0]["name"] == "db-password"
        assert result["secrets"][0]["value"] == "super-secret"
        assert result["secrets"][0]["content_type"] == "text/plain"

    def test_falls_back_to_access_denied_marker_when_payload_fetch_fails(self):
        ctx = _ctx(sources="secretmanager")
        mock_rm = MagicMock()
        mock_projects = mock_rm.ProjectsClient.return_value
        mock_projects.search_projects.return_value = [MagicMock(project_id="proj-1")]

        mock_secretmanager = MagicMock()
        mock_client = mock_secretmanager.SecretManagerServiceClient.return_value

        secret = MagicMock()
        secret.name = "projects/proj-1/secrets/app-token"
        secret.annotations = {}
        mock_client.list_secrets.return_value = [secret]
        mock_client.access_secret_version.side_effect = RuntimeError("denied")

        with (
            patch(
                "quantum_mechanic.techniques.collection.get_secrets.resourcemanager_v3",
                mock_rm,
            ),
            patch(
                "quantum_mechanic.techniques.collection.get_secrets.secretmanager",
                mock_secretmanager,
            ),
        ):
            result = execute(ctx)

        assert result["count"] == 1
        assert result["secrets"][0]["value"] == "[ACCESS DENIED]"


class TestGetSecretsAWS:
    def test_retrieves_aws_secret_string(self):
        ctx = _ctx(provider="aws", secret_name="prod/db-password")
        client = MagicMock()
        client.list_secrets.return_value = {
            "SecretList": [
                {
                    "Name": "prod/db-password",
                    "ARN": (
                        "arn:aws:secretsmanager:us-east-1:111122223333:"
                        "secret:prod/db-password"
                    ),
                }
            ]
        }
        client.get_secret_value.return_value = {"SecretString": "super-secret"}

        ctx.session.get_available_regions.return_value = ["us-east-1"]
        ctx.session.client.return_value = client

        result = execute(ctx)

        assert result["provider"] == "aws"
        assert result["count"] == 1
        assert result["secrets"][0]["value"] == "super-secret"
        assert result["secrets"][0]["content_type"] == "text/plain"

    def test_marks_access_denied_when_secret_read_fails(self):
        ctx = _ctx(provider="aws")
        client = MagicMock()
        client.list_secrets.return_value = {
            "SecretList": [
                {
                    "Name": "prod/api-token",
                    "ARN": (
                        "arn:aws:secretsmanager:us-east-1:111122223333:"
                        "secret:prod/api-token"
                    ),
                }
            ]
        }
        client.get_secret_value.side_effect = RuntimeError("denied")

        ctx.session.get_available_regions.return_value = ["us-east-1"]
        ctx.session.client.return_value = client

        result = execute(ctx)

        assert result["count"] == 1
        assert result["secrets"][0]["value"] == "[ACCESS DENIED]"


class TestAwsSourceSelection:
    def _aws_ctx(self, sources: str | None, clients: dict) -> MagicMock:
        ctx = _ctx(provider="aws", sources=sources)
        ctx.session.get_available_regions.return_value = ["us-east-1"]

        def _client(service, **kwargs):
            return clients.get(service, MagicMock())

        ctx.session.client.side_effect = _client
        return ctx

    def test_sources_filter_runs_only_requested(self):
        """--param sources=ssm must not touch Secrets Manager or other sources."""
        ssm = MagicMock()
        pag = MagicMock()
        pag.paginate.return_value = [
            {"Parameters": [{"Name": "/x", "Value": "v", "Type": "String"}]}
        ]
        ssm.get_paginator.return_value = pag
        sm = MagicMock()  # would raise if iterated as a real response

        result = execute(self._aws_ctx("ssm", {"ssm": ssm, "secretsmanager": sm}))

        assert result["sources"] == ["ssm"]
        assert result["count"] == 1
        assert result["secrets"][0]["content_type"] == "ssm-string"
        sm.list_secrets.assert_not_called()

    def test_default_runs_all_aws_sources(self):
        sm = MagicMock()
        sm.list_secrets.return_value = {"SecretList": []}  # terminates the paginator
        result = execute(self._aws_ctx(None, {"secretsmanager": sm}))
        assert result["sources"] == [
            "secretsmanager",
            "ssm",
            "lambda-env",
            "ecs",
            "userdata",
            "cfn",
        ]


class TestAzureSourceSelection:
    def test_sources_filter_runs_only_requested(self, monkeypatch):
        import quantum_mechanic.techniques.collection.get_secrets as gs

        called = []
        monkeypatch.setattr(gs, "_azure_keyvault", lambda ctx: called.append("kv") or [])
        monkeypatch.setitem(
            gs._AZURE_EXTRA_COLLECTORS,
            "automation",
            lambda ctx: [
                {
                    "vault": "automation:a",
                    "name": "V",
                    "value": "x",
                    "content_type": "azure-automation-variable",
                }
            ],
        )
        monkeypatch.setitem(
            gs._AZURE_EXTRA_COLLECTORS,
            "appsettings",
            lambda ctx: called.append("appsettings") or [],
        )

        result = execute(_ctx(provider="azure", sources="automation"))

        assert result["sources"] == ["automation"]
        assert result["count"] == 1
        assert "kv" not in called  # keyvault not run
        assert "appsettings" not in called  # appsettings not run


class TestGcpSourceSelection:
    def test_sources_filter_runs_only_requested(self, monkeypatch):
        import quantum_mechanic.techniques.collection.get_secrets as gs

        called = []
        monkeypatch.setattr(gs, "_gcp_projects", lambda ctx: ["p"])
        monkeypatch.setattr(
            gs, "_gcp_secret_manager", lambda ctx, projects: called.append("sm") or []
        )
        monkeypatch.setitem(
            gs._GCP_EXTRA_COLLECTORS,
            "gce-metadata",
            lambda ctx, projects: [
                {
                    "vault": "gce-metadata:vm@p",
                    "name": "startup-script",
                    "value": "x",
                    "content_type": "gce-metadata",
                }
            ],
        )
        monkeypatch.setitem(
            gs._GCP_EXTRA_COLLECTORS,
            "gcf-env",
            lambda ctx, projects: called.append("gcf") or [],
        )

        result = execute(_ctx(provider="gcp", sources="gce-metadata"))

        assert result["sources"] == ["gce-metadata"]
        assert result["count"] == 1
        assert "sm" not in called  # secret manager not run
        assert "gcf" not in called  # functions not run


class TestOciVault:
    def test_reads_vault_secrets_across_compartments(self):
        import base64 as b64

        from quantum_mechanic.techniques.collection.get_secrets import _oci

        summary = MagicMock()
        summary.secret_name = "db-pass"
        summary.id = "ocid1.vaultsecret.oc1..aaa"
        summary.lifecycle_state = "ACTIVE"
        vaults_client = MagicMock()
        vaults_client.list_secrets.return_value = MagicMock(data=[summary])

        identity_client = MagicMock()
        identity_client.list_compartments.return_value = MagicMock(data=[])  # tenancy only

        bundle = MagicMock()
        bundle.secret_bundle_content = MagicMock(content=b64.b64encode(b"s3cr3t").decode())
        secrets_client = MagicMock()
        secrets_client.get_secret_bundle.return_value = MagicMock(data=bundle)

        ctx = MagicMock()
        ctx.get_param.return_value = None  # no target / secret_name filter
        ctx.session = {"config": {"tenancy": "ocid1.tenancy.oc1..aaa"}}

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity_client),
            patch("oci.vault.VaultsClient", lambda **k: vaults_client),
            patch("oci.secrets.SecretsClient", lambda **k: secrets_client),
        ):
            result = _oci(ctx)

        assert result["provider"] == "oci"
        assert result["sources"] == ["vault"]
        assert result["count"] == 1
        row = result["secrets"][0]
        assert row["name"] == "db-pass"
        assert row["value"] == "s3cr3t"
        assert row["content_type"] == "oci-vault-secret"
        assert row["vault"] == "oci-vault:ocid1.tenancy.oc1..aaa"

    def test_skips_deleted_secrets(self):
        from quantum_mechanic.techniques.collection.get_secrets import _oci

        summary = MagicMock()
        summary.secret_name = "gone"
        summary.lifecycle_state = "DELETED"
        vaults_client = MagicMock()
        vaults_client.list_secrets.return_value = MagicMock(data=[summary])
        identity_client = MagicMock()
        identity_client.list_compartments.return_value = MagicMock(data=[])

        ctx = MagicMock()
        ctx.get_param.return_value = None
        ctx.session = {"config": {"tenancy": "ocid1.tenancy.oc1..aaa"}}

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity_client),
            patch("oci.vault.VaultsClient", lambda **k: vaults_client),
            patch("oci.secrets.SecretsClient", lambda **k: MagicMock()),
        ):
            result = _oci(ctx)

        assert result["count"] == 0
