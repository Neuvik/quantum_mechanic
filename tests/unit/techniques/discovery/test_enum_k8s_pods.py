"""Unit tests for discovery/enum_k8s_pods (mocked at ctx.session)."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.techniques.discovery.enum_k8s_pods import execute

MODULE = "quantum_mechanic.techniques.discovery.enum_k8s_pods"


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


def _pod(name, *, sa="default", host_pid=False, privileged=False, host_path=False):
    sc = (
        SimpleNamespace(privileged=privileged, allow_privilege_escalation=False, capabilities=None)
        if privileged
        else None
    )
    volumes = [SimpleNamespace(host_path=SimpleNamespace(path="/"))] if host_path else []
    return SimpleNamespace(
        metadata=SimpleNamespace(namespace="default", name=name),
        spec=SimpleNamespace(
            service_account_name=sa,
            node_name="node-1",
            host_pid=host_pid,
            host_network=False,
            host_ipc=False,
            volumes=volumes,
            containers=[SimpleNamespace(security_context=sc)],
        ),
    )


def test_unsupported_provider():
    """OUTCOME: a non-kubernetes provider is rejected."""
    ctx = _ctx()
    ctx.provider_name = "gcp"
    assert "not supported" in execute(ctx)["error"]


def test_no_session():
    """OUTCOME: missing api_client returns an error."""
    assert execute(_ctx(session={}))["error"] == "No active Kubernetes session."


@patch(f"{MODULE}.client")
def test_flags_escape_candidates(mock_client):
    """OUTCOME: privileged/hostPID/hostPath pods are flagged as escape candidates."""
    pods = SimpleNamespace(
        items=[
            _pod("web-1"),  # benign
            _pod("privmount", host_pid=True, privileged=True, host_path=True),
        ]
    )
    mock_client.CoreV1Api.return_value.list_pod_for_all_namespaces.return_value = pods

    res = execute(_ctx())

    assert res["status"] == "success"
    assert res["pod_count"] == 2
    assert len(res["escape_candidates"]) == 1
    flags = res["escape_candidates"][0]["risk_flags"]
    assert "hostPID" in flags and "privileged" in flags and "hostPath" in flags


@patch(f"{MODULE}.client")
def test_finding_raised(mock_client):
    """OUTCOME: ctx.finding fires when escape candidates exist."""
    pods = SimpleNamespace(items=[_pod("p", privileged=True)])
    mock_client.CoreV1Api.return_value.list_pod_for_all_namespaces.return_value = pods
    ctx = _ctx()
    execute(ctx)
    ctx.finding.assert_called_once()


@patch(f"{MODULE}.client")
def test_namespace_scoped(mock_client):
    """OUTCOME: a namespace param routes to the namespaced list call."""
    pods = SimpleNamespace(items=[_pod("p")])
    core = mock_client.CoreV1Api.return_value
    core.list_namespaced_pod.return_value = pods

    res = execute(_ctx(params={"namespace": "prod"}))

    core.list_namespaced_pod.assert_called_once_with("prod")
    core.list_pod_for_all_namespaces.assert_not_called()
    assert res["namespace"] == "prod"


@patch(f"{MODULE}.client")
def test_benign_only_no_finding(mock_client):
    """OUTCOME: only benign pods → no finding, empty escape list."""
    pods = SimpleNamespace(items=[_pod("a"), _pod("b")])
    mock_client.CoreV1Api.return_value.list_pod_for_all_namespaces.return_value = pods
    ctx = _ctx()
    res = execute(ctx)
    assert res["escape_candidates"] == []
    ctx.finding.assert_not_called()


@patch(f"{MODULE}.client")
def test_api_error(mock_client):
    """OUTCOME: an API error returns status=error."""
    mock_client.CoreV1Api.return_value.list_pod_for_all_namespaces.side_effect = ApiException(
        status=403, reason="Forbidden"
    )
    res = execute(_ctx())
    assert res["status"] == "error"
    assert "403" in res["error"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
