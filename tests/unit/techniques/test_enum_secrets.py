from unittest.mock import MagicMock, patch

from quantum_mechanic.techniques.discovery.enum_secrets import execute


def _ctx(
    provider: str = "gcp",
    *,
    account_id: str = "proj-default",
    target: str | None = None,
) -> MagicMock:
    ctx = MagicMock()
    ctx.provider_name = provider
    ctx.session = MagicMock()
    ctx.get_param.side_effect = lambda name, default=None: target if name == "target" else default
    ctx.whoami.return_value = MagicMock(account_id=account_id)
    return ctx


class TestEnumSecretsGCP:
    def test_unknown_provider_returns_error(self):
        result = execute(_ctx(provider="entra"))
        assert "error" in result
        assert "secrets" in result

    def test_import_guard_returns_error(self):
        with (
            patch("quantum_mechanic.techniques.discovery.enum_secrets.secretmanager", None),
            patch("quantum_mechanic.techniques.discovery.enum_secrets.resourcemanager_v3", None),
        ):
            result = execute(_ctx())

        assert "error" in result
        assert "google-cloud-secret-manager" in result["error"]

    def test_enumerates_secret_manager_inventory(self):
        ctx = _ctx()
        mock_rm = MagicMock()
        mock_projects = mock_rm.ProjectsClient.return_value
        mock_projects.search_projects.return_value = [MagicMock(project_id="proj-1")]

        mock_secretmanager = MagicMock()
        mock_client = mock_secretmanager.SecretManagerServiceClient.return_value

        secret = MagicMock()
        secret.name = "projects/proj-1/secrets/app-prod-password"
        replication = MagicMock()
        replication.automatic = object()
        replication.user_managed = None
        secret.replication = replication
        mock_client.list_secrets.return_value = [secret]

        with (
            patch(
                "quantum_mechanic.techniques.discovery.enum_secrets.resourcemanager_v3",
                mock_rm,
            ),
            patch(
                "quantum_mechanic.techniques.discovery.enum_secrets.secretmanager",
                mock_secretmanager,
            ),
        ):
            result = execute(ctx)

        assert result["provider"] == "gcp"
        assert result["total"] == 1
        assert result["secrets"][0]["name"] == "app-prod-password"
        assert result["secrets"][0]["backend"] == "Secret Manager (automatic)"

    def test_target_filter_only_returns_matching_secret(self):
        ctx = _ctx(target="keep-me")
        mock_rm = MagicMock()
        mock_projects = mock_rm.ProjectsClient.return_value
        mock_projects.search_projects.return_value = [MagicMock(project_id="proj-1")]

        mock_secretmanager = MagicMock()
        mock_client = mock_secretmanager.SecretManagerServiceClient.return_value

        keep = MagicMock()
        keep.name = "projects/proj-1/secrets/keep-me"
        keep.replication = MagicMock(automatic=object(), user_managed=None)

        drop = MagicMock()
        drop.name = "projects/proj-1/secrets/drop-me"
        drop.replication = MagicMock(automatic=object(), user_managed=None)

        mock_client.list_secrets.return_value = [keep, drop]

        with (
            patch(
                "quantum_mechanic.techniques.discovery.enum_secrets.resourcemanager_v3",
                mock_rm,
            ),
            patch(
                "quantum_mechanic.techniques.discovery.enum_secrets.secretmanager",
                mock_secretmanager,
            ),
        ):
            result = execute(ctx)

        assert result["total"] == 1
        assert result["secrets"][0]["name"] == "keep-me"
        assert result["secrets"][0]["scope"] == "proj-1"


class TestEnumSecretsAWS:
    def test_aws_enumerates_secrets_manager_inventory(self):
        ctx = _ctx(provider="aws")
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

        ctx.session.get_available_regions.return_value = ["us-east-1"]
        ctx.session.client.return_value = client

        result = execute(ctx)

        assert result["provider"] == "aws"
        assert result["total"] == 1
        assert result["secrets"][0]["scope"] == "us-east-1"
        assert result["secrets"][0]["backend"] == "Secrets Manager"


def _azure_clients(props):
    """Build (sub_client, kv_client, secret_client) mocks for a single vault.

    `props` is the list of property objects list_properties_of_secrets yields.
    The vault exposes a ready vault_uri so the get-properties fallback is skipped.
    """
    sub = MagicMock(subscription_id="sub-1")
    sub_client = MagicMock()
    sub_client.subscriptions.list.return_value = [sub]

    vault = MagicMock()
    vault.name = "corp-vault"
    vault.properties.vault_uri = "https://corp-vault.vault.azure.net/"
    kv_client = MagicMock()
    kv_client.vaults.list.return_value = [vault]

    secret_client = MagicMock()
    secret_client.list_properties_of_secrets.return_value = props
    return sub_client, kv_client, secret_client


class TestEnumSecretsAzure:
    def test_lists_keyvault_inventory_without_fetching_values(self):
        prop_a = MagicMock()
        prop_a.name = "api-key"
        prop_a.id = "https://corp-vault.vault.azure.net/secrets/api-key"
        prop_b = MagicMock()
        prop_b.name = "db-password"
        prop_b.id = "https://corp-vault.vault.azure.net/secrets/db-password"

        sub_client, kv_client, mock_client = _azure_clients([prop_a, prop_b])

        with (
            patch("azure.mgmt.subscription.SubscriptionClient", lambda cred: sub_client),
            patch(
                "azure.mgmt.keyvault.KeyVaultManagementClient",
                lambda cred, sub_id: kv_client,
            ),
            patch("azure.keyvault.secrets.SecretClient", lambda **k: mock_client),
        ):
            result = execute(_ctx(provider="azure"))

        assert result["provider"] == "azure"
        assert result["total"] == 2
        assert {r["name"] for r in result["secrets"]} == {"api-key", "db-password"}
        assert all(r["backend"] == "Key Vault" for r in result["secrets"])
        assert all(r["scope"] == "corp-vault" for r in result["secrets"])
        # Inventory only: the value-fetch call must never be made.
        assert mock_client.get_secret.called is False

    def test_target_filter_only_returns_matching_secret(self):
        keep = MagicMock()
        keep.name = "keep-me"
        keep.id = "https://corp-vault.vault.azure.net/secrets/keep-me"
        drop = MagicMock()
        drop.name = "drop-me"
        drop.id = "https://corp-vault.vault.azure.net/secrets/drop-me"

        sub_client, kv_client, mock_client = _azure_clients([keep, drop])

        with (
            patch("azure.mgmt.subscription.SubscriptionClient", lambda cred: sub_client),
            patch(
                "azure.mgmt.keyvault.KeyVaultManagementClient",
                lambda cred, sub_id: kv_client,
            ),
            patch("azure.keyvault.secrets.SecretClient", lambda **k: mock_client),
        ):
            result = execute(_ctx(provider="azure", target="keep-me"))

        assert result["total"] == 1
        assert result["secrets"][0]["name"] == "keep-me"
        assert mock_client.get_secret.called is False

    def test_import_guard_returns_error(self):
        import sys

        # Simulate the Azure SDK being absent so the local imports raise ImportError.
        with patch.dict(
            sys.modules,
            {
                "azure.keyvault.secrets": None,
                "azure.mgmt.keyvault": None,
                "azure.mgmt.subscription": None,
            },
        ):
            result = execute(_ctx(provider="azure"))

        assert "error" in result
        assert "azure-mgmt-keyvault" in result["error"]
        assert result["secrets"] == []


class TestEnumSecretsOci:
    def _oci_ctx(self, target=None):
        ctx = MagicMock()
        ctx.provider_name = "oci"
        ctx.session = {"config": {"tenancy": "ocid1.tenancy.oc1..aaa"}}
        ctx.get_param.side_effect = (
            lambda name, default=None: target if name == "target" else default
        )
        return ctx

    def test_lists_vault_summaries_and_skips_deleted(self):
        active = MagicMock()
        active.secret_name = "db-pass"
        active.id = "ocid1.vaultsecret.oc1..active"
        active.lifecycle_state = "ACTIVE"

        gone = MagicMock()
        gone.secret_name = "old-pass"
        gone.id = "ocid1.vaultsecret.oc1..gone"
        gone.lifecycle_state = "DELETED"

        vaults_client = MagicMock()
        vaults_client.list_secrets.return_value = MagicMock(data=[active, gone])

        identity_client = MagicMock()
        identity_client.list_compartments.return_value = MagicMock(data=[])  # tenancy only

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity_client),
            patch("oci.vault.VaultsClient", lambda **k: vaults_client),
        ):
            result = execute(self._oci_ctx())

        assert result["provider"] == "oci"
        assert result["total"] == 1
        row = result["secrets"][0]
        assert row["name"] == "db-pass"
        assert row["backend"] == "OCI Vault"
        assert row["scope"] == "ocid1.tenancy.oc1..aaa"
        assert row["uri"] == "ocid1.vaultsecret.oc1..active"
        # "old-pass" (DELETED) must be excluded.
        assert "old-pass" not in {r["name"] for r in result["secrets"]}

    def test_target_filter_only_returns_matching_secret(self):
        keep = MagicMock()
        keep.secret_name = "keep-me"
        keep.id = "ocid1.vaultsecret.oc1..keep"
        keep.lifecycle_state = "ACTIVE"
        drop = MagicMock()
        drop.secret_name = "drop-me"
        drop.id = "ocid1.vaultsecret.oc1..drop"
        drop.lifecycle_state = "ACTIVE"

        vaults_client = MagicMock()
        vaults_client.list_secrets.return_value = MagicMock(data=[keep, drop])
        identity_client = MagicMock()
        identity_client.list_compartments.return_value = MagicMock(data=[])

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity_client),
            patch("oci.vault.VaultsClient", lambda **k: vaults_client),
        ):
            result = execute(self._oci_ctx(target="keep-me"))

        assert result["total"] == 1
        assert result["secrets"][0]["name"] == "keep-me"

    def test_import_guard_returns_note(self):
        import sys

        with patch.dict(sys.modules, {"oci": None}):
            result = execute(self._oci_ctx())

        assert result["provider"] == "oci"
        assert result["secrets"] == []
        assert result["total"] == 0
        assert "oci not installed" in result["note"]
