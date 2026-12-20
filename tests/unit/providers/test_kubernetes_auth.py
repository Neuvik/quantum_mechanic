"""Unit tests for the Kubernetes auth provider.

Fake hosts use the RFC-reserved `.example` TLD; tokens are obviously
fake literals. No real cluster endpoints or credentials.
"""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.rest import ApiException

from quantum_mechanic.providers.kubernetes.auth import KubernetesAuthProvider

FAKE_SERVER = "https://kube.example:6443"
FAKE_TOKEN = "FAKE-SA-TOKEN"

KUBECONFIG_YAML = """
apiVersion: v1
kind: Config
current-context: ctx1
clusters:
- name: cluster1
  cluster:
    server: https://kube.example:6443
contexts:
- name: ctx1
  context:
    cluster: cluster1
    namespace: target-ns
    user: user1
users:
- name: user1
  user:
    token: FAKE-SA-TOKEN
"""


@pytest.fixture
def provider() -> KubernetesAuthProvider:
    return KubernetesAuthProvider()


class TestKubernetesAuthenticate:
    @patch("quantum_mechanic.providers.kubernetes.auth.config")
    def test_authenticate_kubeconfig(self, mock_config, provider):
        """OUTCOME: inline kubeconfig yields a session with context/cluster/namespace."""
        fake_client = MagicMock()
        fake_client.configuration.host = FAKE_SERVER
        mock_config.new_client_from_config_dict.return_value = fake_client

        session = provider.authenticate(
            {"method": "kubeconfig", "kubeconfig": KUBECONFIG_YAML}
        )

        assert session["api_client"] is fake_client
        assert session["context"] == "ctx1"
        assert session["cluster"] == "cluster1"
        assert session["server"] == FAKE_SERVER
        assert session["namespace"] == "target-ns"
        mock_config.new_client_from_config_dict.assert_called_once()

    def test_authenticate_kubeconfig_missing_doc(self, provider):
        """OUTCOME: kubeconfig method without a document raises ValueError."""
        with pytest.raises(ValueError, match="requires a 'kubeconfig'"):
            provider.authenticate({"method": "kubeconfig"})

    def test_authenticate_kubeconfig_bad_yaml(self, provider):
        """OUTCOME: malformed YAML surfaces as a ValueError, not a raw YAMLError."""
        with pytest.raises(ValueError, match="not valid YAML"):
            provider.authenticate({"method": "kubeconfig", "kubeconfig": "key: : :\n- ["})

    @patch("quantum_mechanic.providers.kubernetes.auth.client")
    def test_authenticate_token_insecure(self, mock_client, provider):
        """OUTCOME: token + insecure builds a session; TLS verification is off."""
        config_obj = SimpleNamespace(api_key={}, api_key_prefix={})
        mock_client.Configuration.return_value = config_obj
        mock_client.ApiClient.return_value = "api-client-sentinel"

        session = provider.authenticate(
            {
                "method": "token",
                "server": FAKE_SERVER,
                "token": FAKE_TOKEN,
                "insecure_skip_tls_verify": True,
            }
        )

        assert session["api_client"] == "api-client-sentinel"
        assert session["server"] == FAKE_SERVER
        assert config_obj.verify_ssl is False
        assert config_obj.api_key["authorization"] == FAKE_TOKEN
        assert config_obj.api_key_prefix["authorization"] == "Bearer"

    def test_authenticate_token_missing_fields(self, provider):
        """OUTCOME: token method without server/token raises ValueError."""
        with pytest.raises(ValueError, match="token auth requires"):
            provider.authenticate({"method": "token", "server": FAKE_SERVER})

    @patch("quantum_mechanic.providers.kubernetes.auth.client")
    def test_authenticate_token_requires_ca_or_insecure(self, mock_client, provider):
        """OUTCOME: TLS cannot be silently skipped — needs --ca-cert or --insecure."""
        mock_client.Configuration.return_value = SimpleNamespace(api_key={}, api_key_prefix={})
        with pytest.raises(ValueError, match="cannot be silently skipped"):
            provider.authenticate(
                {"method": "token", "server": FAKE_SERVER, "token": FAKE_TOKEN}
            )

    def test_authenticate_unknown_method(self, provider):
        """OUTCOME: an unsupported method raises ValueError."""
        with pytest.raises(ValueError, match="Unsupported Kubernetes auth method"):
            provider.authenticate({"method": "smartcard"})


class TestKubernetesWhoAmI:
    @patch("quantum_mechanic.providers.kubernetes.auth.client")
    def test_whoami_service_account(self, mock_client, provider):
        """OUTCOME: a SA username classifies as service_account with ns/name friendly name."""
        user_info = SimpleNamespace(
            username="system:serviceaccount:target-ns:svc-runner",
            groups=["system:serviceaccounts", "system:authenticated"],
            uid="uid-123",
            extra=None,
        )
        review = SimpleNamespace(status=SimpleNamespace(user_info=user_info))
        auth = mock_client.AuthenticationV1Api.return_value
        auth.create_self_subject_review.return_value = review

        session = {
            "api_client": MagicMock(),
            "server": FAKE_SERVER,
            "cluster": "cluster1",
            "context": "ctx1",
        }
        result = provider.whoami(session)

        assert result.provider == "kubernetes"
        assert result.principal_type == "service_account"
        assert result.principal_id == "system:serviceaccount:target-ns:svc-runner"
        assert result.friendly_name == "target-ns/svc-runner"
        assert result.account_id == "cluster1"
        assert "system:serviceaccounts" in result.extra["groups"]
        assert result.extra["resolved_via"] == "self_subject_review"

    @patch("quantum_mechanic.providers.kubernetes.auth.client")
    def test_whoami_user(self, mock_client, provider):
        """OUTCOME: a plain username classifies as a user."""
        user_info = SimpleNamespace(
            username="alice@target-org.example", groups=[], uid=None, extra=None
        )
        review = SimpleNamespace(status=SimpleNamespace(user_info=user_info))
        auth = mock_client.AuthenticationV1Api.return_value
        auth.create_self_subject_review.return_value = review

        result = provider.whoami({"api_client": MagicMock(), "cluster": "cluster1"})

        assert result.principal_type == "user"
        assert result.friendly_name == "alice@target-org.example"

    @patch("quantum_mechanic.providers.kubernetes.auth.client")
    def test_whoami_fallback_on_api_error(self, mock_client, provider):
        """OUTCOME: SelfSubjectReview failure falls back to the context identity."""
        mock_client.AuthenticationV1Api.return_value.create_self_subject_review.side_effect = (
            ApiException(status=404, reason="Not Found")
        )

        result = provider.whoami(
            {"api_client": MagicMock(), "cluster": "cluster1", "context": "ctx1"}
        )

        assert result.extra["resolved_via"] == "fallback"
        assert result.friendly_name == "context:ctx1"

    @patch("quantum_mechanic.providers.kubernetes.auth.client")
    def test_whoami_unknown_when_no_identity(self, mock_client, provider):
        """OUTCOME: no username and no context yields an 'unknown' principal, not a crash."""
        mock_client.AuthenticationV1Api.return_value.create_self_subject_review.side_effect = (
            ApiException(status=403, reason="Forbidden")
        )

        result = provider.whoami({"api_client": MagicMock(), "cluster": "cluster1"})

        assert result.principal_type == "unknown"
        assert result.principal_id == "unknown"
