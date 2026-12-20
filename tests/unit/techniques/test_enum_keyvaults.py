from unittest.mock import MagicMock, patch

from quantum_mechanic.techniques.discovery.enum_keyvaults import execute

_TENANCY = "ocid1.tenancy.oc1..aaaaaaaatenancy"
_VAULT_OCID = "ocid1.vault.oc1.iad.aaaaaaaavaultaaa"


def _oci_summary(
    *,
    name: str = "vault-a",
    lifecycle: str = "ACTIVE",
    management_endpoint: str | None = None,
    vault_type: str = "DEFAULT",
    vault_id: str = _VAULT_OCID,
) -> MagicMock:
    """Build an OCI KmsVault summary mock with explicit attributes.

    management_endpoint / vault_type are set explicitly because a bare MagicMock
    attribute is truthy and would otherwise trip the best-effort key-count path
    against a real client.
    """
    summary = MagicMock()
    summary.display_name = name
    summary.id = vault_id
    summary.lifecycle_state = lifecycle
    summary.management_endpoint = management_endpoint
    summary.vault_type = vault_type
    return summary


def _oci_ctx(*, target: str | None = None) -> MagicMock:
    ctx = MagicMock()
    ctx.provider_name = "oci"
    ctx.session = {"config": {"tenancy": _TENANCY, "region": "us-ashburn-1"}}
    ctx.get_param.side_effect = lambda k: target if k == "target" else None
    return ctx


def _ctx(provider: str = "gcp", *, account_id: str = "proj-default") -> MagicMock:
    ctx = MagicMock()
    ctx.provider_name = provider
    ctx.session = MagicMock()
    ctx.get_param.return_value = None
    ctx.whoami.return_value = MagicMock(account_id=account_id)
    return ctx


class TestEnumKeyvaultsAWS:
    def test_aws_enumerates_kms_keys_and_aliases(self):
        ctx = _ctx(provider="aws")
        kms = MagicMock()
        kms.list_aliases.return_value = {
            "Aliases": [{"AliasName": "alias/app-prod", "TargetKeyId": "key-123"}],
            "Truncated": False,
        }
        kms.list_keys.return_value = {
            "Keys": [{"KeyId": "key-123"}],
            "Truncated": False,
        }
        kms.describe_key.return_value = {
            "KeyMetadata": {"Arn": "arn:aws:kms:us-east-1:111122223333:key/key-123"},
        }

        ctx.session.get_available_regions.return_value = ["us-east-1"]
        ctx.session.client.return_value = kms

        result = execute(ctx)

        assert result["provider"] == "aws"
        assert result["total"] == 1
        assert result["vaults"][0]["name"] == "alias/app-prod"
        assert result["vaults"][0]["location"] == "us-east-1"
        assert result["vaults"][0]["auth_model"] == "IAM + Key Policy"


class TestEnumKeyvaultsGCP:
    def test_gcp_import_guard_returns_error(self):
        with (
            patch("quantum_mechanic.techniques.discovery.enum_keyvaults.kms_v1", None),
            patch("quantum_mechanic.techniques.discovery.enum_keyvaults.resourcemanager_v3", None),
        ):
            result = execute(_ctx())

        assert "error" in result
        assert "google-cloud-kms" in result["error"]

    def test_gcp_enumerates_cloud_kms_key_rings(self):
        ctx = _ctx()
        mock_rm = MagicMock()
        mock_projects = mock_rm.ProjectsClient.return_value
        mock_projects.search_projects.return_value = [MagicMock(project_id="proj-1")]

        mock_kms = MagicMock()
        mock_client = mock_kms.KeyManagementServiceClient.return_value
        key_ring = MagicMock()
        key_ring.name = "projects/proj-1/locations/us-central1/keyRings/ring-a"
        mock_client.list_key_rings.return_value = [key_ring]

        with (
            patch(
                "quantum_mechanic.techniques.discovery.enum_keyvaults.resourcemanager_v3",
                mock_rm,
            ),
            patch("quantum_mechanic.techniques.discovery.enum_keyvaults.kms_v1", mock_kms),
        ):
            result = execute(ctx)

        assert result["provider"] == "gcp"
        assert result["total"] == 1
        assert result["vaults"][0]["name"] == "ring-a"
        assert result["vaults"][0]["location"] == "us-central1"
        assert result["vaults"][0]["auth_model"] == "IAM"
        assert result["vaults"][0]["project_id"] == "proj-1"

    def test_gcp_falls_back_to_default_project(self):
        ctx = _ctx(account_id="fallback-proj")
        mock_rm = MagicMock()
        mock_projects = mock_rm.ProjectsClient.return_value
        mock_projects.search_projects.side_effect = RuntimeError("denied")

        mock_kms = MagicMock()
        mock_client = mock_kms.KeyManagementServiceClient.return_value
        mock_client.list_key_rings.return_value = []

        with (
            patch(
                "quantum_mechanic.techniques.discovery.enum_keyvaults.resourcemanager_v3",
                mock_rm,
            ),
            patch("quantum_mechanic.techniques.discovery.enum_keyvaults.kms_v1", mock_kms),
        ):
            result = execute(ctx)

        assert result["provider"] == "gcp"
        mock_client.list_key_rings.assert_called_once_with(
            request={"parent": "projects/fallback-proj/locations/-"}
        )
        ctx.warn.assert_called()


class TestEnumKeyvaultsOCI:
    def test_oci_not_installed_guard(self):
        import builtins

        real_import = builtins.__import__

        def _no_oci(name, *args, **kwargs):
            if name == "oci":
                raise ImportError("no oci")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=_no_oci):
            result = execute(_oci_ctx())

        assert result == {"provider": "oci", "vaults": [], "note": "oci not installed."}

    def test_oci_enumerates_vaults_across_compartments(self):
        ctx = _oci_ctx()
        _child = "ocid1.compartment.oc1..child"

        # Distinct vault per compartment so we prove both are iterated and that
        # each row carries its own compartment id.
        def _vaults_for(compartment_id):
            if compartment_id == _TENANCY:
                return MagicMock(data=[_oci_summary(name="root-vault")])
            return MagicMock(
                data=[
                    _oci_summary(
                        name="child-vault", vault_id="ocid1.vault.oc1.iad.child"
                    )
                ]
            )

        kms_vault = MagicMock()
        kms_vault.list_vaults.side_effect = _vaults_for
        identity = MagicMock()
        identity.list_compartments.return_value = MagicMock(
            data=[MagicMock(id=_child)]
        )

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity),
            patch("oci.key_management.KmsVaultClient", lambda **k: kms_vault),
        ):
            result = execute(ctx)

        assert result["provider"] == "oci"
        assert result["total"] == 2
        identity.list_compartments.assert_called_once_with(
            _TENANCY, compartment_id_in_subtree=True
        )

        by_name = {row["name"]: row for row in result["vaults"]}
        assert by_name["root-vault"]["compartment_id"] == _TENANCY
        assert by_name["root-vault"]["uri"] == _VAULT_OCID
        assert by_name["child-vault"]["compartment_id"] == _child
        # Shared row shape, exercised on the tenancy row.
        root = by_name["root-vault"]
        assert root["location"] == "us-ashburn-1"
        assert root["auth_model"] == "IAM"
        assert root["public_access"] == "Private API"
        assert "key_count" not in root  # no management endpoint -> key path skipped

    def test_oci_skips_deleted_vaults(self):
        ctx = _oci_ctx()
        summary = _oci_summary(name="gone", lifecycle="DELETED")

        kms_vault = MagicMock()
        kms_vault.list_vaults.return_value = MagicMock(data=[summary])
        identity = MagicMock()
        identity.list_compartments.return_value = MagicMock(data=[])

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity),
            patch("oci.key_management.KmsVaultClient", lambda **k: kms_vault),
        ):
            result = execute(ctx)

        assert result["total"] == 0

    def test_oci_target_name_filter(self):
        ctx = _oci_ctx(target="vault-a")
        keep = _oci_summary(name="vault-a")
        drop = _oci_summary(name="vault-b", vault_id="ocid1.vault.oc1.iad.bbb")

        kms_vault = MagicMock()
        kms_vault.list_vaults.return_value = MagicMock(data=[keep, drop])
        identity = MagicMock()
        identity.list_compartments.return_value = MagicMock(data=[])

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity),
            patch("oci.key_management.KmsVaultClient", lambda **k: kms_vault),
        ):
            result = execute(ctx)

        assert result["total"] == 1
        assert result["vaults"][0]["name"] == "vault-a"

    def test_oci_attaches_key_count_when_endpoint_present(self):
        """Positive control: a reachable management endpoint yields key_count."""
        ctx = _oci_ctx()
        summary = _oci_summary(
            name="prod-vault", management_endpoint="https://mgmt.kms.example"
        )

        kms_vault = MagicMock()
        kms_vault.list_vaults.return_value = MagicMock(data=[summary])
        identity = MagicMock()
        identity.list_compartments.return_value = MagicMock(data=[])

        mgmt = MagicMock()
        mgmt.list_keys.return_value = MagicMock(data=[MagicMock(), MagicMock(), MagicMock()])

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity),
            patch("oci.key_management.KmsVaultClient", lambda **k: kms_vault),
            patch("oci.key_management.KmsManagementClient", lambda **k: mgmt),
        ):
            result = execute(ctx)

        assert result["total"] == 1
        assert result["vaults"][0]["key_count"] == 3
        mgmt.list_keys.assert_called_once_with(compartment_id=_TENANCY)

    def test_oci_key_listing_failure_keeps_vault_row(self):
        """Best-effort isolation: a list_keys failure must not drop the vault row
        and must not emit a warn (debug-only)."""
        ctx = _oci_ctx()
        summary = _oci_summary(
            name="prod-vault", management_endpoint="https://mgmt.kms.example"
        )

        kms_vault = MagicMock()
        kms_vault.list_vaults.return_value = MagicMock(data=[summary])
        identity = MagicMock()
        identity.list_compartments.return_value = MagicMock(data=[])

        mgmt = MagicMock()
        mgmt.list_keys.side_effect = RuntimeError("401 NotAuthorized")

        with (
            patch("oci.identity.IdentityClient", lambda **k: identity),
            patch("oci.key_management.KmsVaultClient", lambda **k: kms_vault),
            patch("oci.key_management.KmsManagementClient", lambda **k: mgmt),
        ):
            result = execute(ctx)

        assert result["total"] == 1
        row = result["vaults"][0]
        assert row["uri"] == _VAULT_OCID
        assert "key_count" not in row  # failure isolated, row survives
        mgmt.list_keys.assert_called_once()  # the key path really ran
        ctx.warn.assert_not_called()  # no warn-spam on best-effort failure
