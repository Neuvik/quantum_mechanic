"""Unit tests for discovery/enum_k8s_secrets (mocked at ctx.session)."""

import base64
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.techniques.discovery.enum_k8s_secrets import execute

MODULE = "quantum_mechanic.techniques.discovery.enum_k8s_secrets"


def _ctx(params=None, session="default"):
    ctx = MagicMock(spec=ExecutionContext)
    ctx.provider_name = "kubernetes"
    ctx.params = params or {}
    ctx.get_param.side_effect = lambda name, default=None: ctx.params.get(name, default)
    if session == "default":
        ctx.session = {"api_client": MagicMock(), "namespace": "default"}
    else:
        ctx.session = session
    ctx.discovery = MagicMock()
    ctx.finding = MagicMock()
    return ctx


def _secret(name, s_type, data):
    return SimpleNamespace(
        metadata=SimpleNamespace(namespace="default", name=name), type=s_type, data=data
    )


def test_unsupported_provider():
    """OUTCOME: a non-kubernetes provider is rejected."""
    ctx = _ctx()
    ctx.provider_name = "oci"
    assert "not supported" in execute(ctx)["error"]


@patch(f"{MODULE}.client")
def test_flags_high_value(mock_client):
    """OUTCOME: SA-token / dockerconfig secrets are flagged high-value, raising a finding."""
    secrets = SimpleNamespace(
        items=[
            _secret("sa-tok", "kubernetes.io/service-account-token", {"token": "Zm9v"}),
            _secret("plain", "Opaque", {"k": "dmFsdWU="}),
        ]
    )
    mock_client.CoreV1Api.return_value.list_secret_for_all_namespaces.return_value = secrets

    res = execute(_ctx())

    assert res["status"] == "success"
    assert res["secret_count"] == 2
    assert len(res["high_value"]) == 1
    assert res["high_value"][0]["name"] == "sa-tok"


@patch(f"{MODULE}.client")
def test_finding_raised(mock_client):
    """OUTCOME: ctx.finding fires for high-value secrets."""
    secrets = SimpleNamespace(
        items=[_secret("tls", "kubernetes.io/tls", {"tls.crt": "Zm9v"})]
    )
    mock_client.CoreV1Api.return_value.list_secret_for_all_namespaces.return_value = secrets
    ctx = _ctx()
    execute(ctx)
    ctx.finding.assert_called_once()


@patch(f"{MODULE}.client")
def test_metadata_only_by_default(mock_client):
    """OUTCOME: without read=true, no decoded 'values' key is present."""
    secrets = SimpleNamespace(items=[_secret("plain", "Opaque", {"k": "dmFsdWU="})])
    mock_client.CoreV1Api.return_value.list_secret_for_all_namespaces.return_value = secrets
    res = execute(_ctx())
    assert res["decoded"] is False
    assert "values" not in res["secrets"][0]


@patch(f"{MODULE}.client")
def test_read_decodes_values(mock_client):
    """OUTCOME: read=true base64-decodes the secret values."""
    encoded = base64.b64encode(b"super-secret").decode()
    secrets = SimpleNamespace(items=[_secret("plain", "Opaque", {"k": encoded})])
    mock_client.CoreV1Api.return_value.list_secret_for_all_namespaces.return_value = secrets
    res = execute(_ctx(params={"read": True}))
    assert res["decoded"] is True
    assert res["secrets"][0]["values"]["k"] == "super-secret"


@patch(f"{MODULE}.client")
def test_namespace_scoped(mock_client):
    """OUTCOME: a namespace param routes to the namespaced list call."""
    secrets = SimpleNamespace(items=[])
    core = mock_client.CoreV1Api.return_value
    core.list_namespaced_secret.return_value = secrets
    execute(_ctx(params={"namespace": "kube-system"}))
    core.list_namespaced_secret.assert_called_once_with("kube-system")


@patch(f"{MODULE}.client")
def test_api_error(mock_client):
    """OUTCOME: an API error returns status=error."""
    mock_client.CoreV1Api.return_value.list_secret_for_all_namespaces.side_effect = ApiException(
        status=403, reason="Forbidden"
    )
    res = execute(_ctx())
    assert res["status"] == "error"
    assert "403" in res["error"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
