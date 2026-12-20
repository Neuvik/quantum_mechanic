"""Unit tests for discovery/enum_k8s_rbac (mocked at ctx.session)."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.techniques.discovery.enum_k8s_rbac import execute

MODULE = "quantum_mechanic.techniques.discovery.enum_k8s_rbac"


def _ctx(session="default"):
    ctx = MagicMock(spec=ExecutionContext)
    ctx.provider_name = "kubernetes"
    if session == "default":
        ctx.session = {"api_client": MagicMock()}
    else:
        ctx.session = session
    ctx.discovery = MagicMock()
    ctx.finding = MagicMock()
    return ctx


def _rule(verbs, resources):
    return SimpleNamespace(verbs=verbs, resources=resources)


def _role(name, rules, namespace=None):
    return SimpleNamespace(metadata=SimpleNamespace(name=name, namespace=namespace), rules=rules)


def _rbac_mock(mock_client, *, cluster_roles=None, roles=None, denied_call=None):
    rbac = mock_client.RbacAuthorizationV1Api.return_value
    rbac.list_cluster_role.return_value = SimpleNamespace(items=cluster_roles or [])
    rbac.list_role_for_all_namespaces.return_value = SimpleNamespace(items=roles or [])
    rbac.list_cluster_role_binding.return_value = SimpleNamespace(items=[])
    rbac.list_role_binding_for_all_namespaces.return_value = SimpleNamespace(items=[])
    if denied_call:
        getattr(rbac, denied_call).side_effect = ApiException(status=403, reason="Forbidden")
    return rbac


def test_unsupported_provider():
    """OUTCOME: a non-kubernetes provider is rejected."""
    ctx = _ctx()
    ctx.provider_name = "azure"
    assert "not supported" in execute(ctx)["error"]


def test_no_session():
    """OUTCOME: missing api_client returns an error."""
    assert execute(_ctx(session={}))["error"] == "No active Kubernetes session."


@patch(f"{MODULE}.client")
def test_flags_dangerous_cluster_admin(mock_client):
    """OUTCOME: a wildcard-on-wildcard ClusterRole is flagged cluster-admin-like."""
    _rbac_mock(
        mock_client,
        cluster_roles=[_role("cluster-admin", [_rule(["*"], ["*"])])],
    )
    res = execute(_ctx())
    assert res["status"] == "success"
    assert len(res["dangerous_roles"]) == 1
    assert res["dangerous_roles"][0]["scope"] == "cluster"
    assert "cluster-admin-like" in res["dangerous_roles"][0]["reasons"]


@patch(f"{MODULE}.client")
def test_flags_secret_reader_namespaced(mock_client):
    """OUTCOME: a namespaced role that reads secrets is flagged with its namespace."""
    _rbac_mock(
        mock_client,
        roles=[_role("secret-reader", [_rule(["get", "list"], ["secrets"])], namespace="prod")],
    )
    res = execute(_ctx())
    dangerous = res["dangerous_roles"]
    assert len(dangerous) == 1
    assert dangerous[0]["scope"] == "namespace"
    assert dangerous[0]["namespace"] == "prod"
    assert "read access to secrets" in dangerous[0]["reasons"]


@patch(f"{MODULE}.client")
def test_benign_role_not_flagged(mock_client):
    """OUTCOME: a read-only pods role is not flagged and raises no finding."""
    _rbac_mock(mock_client, cluster_roles=[_role("viewer", [_rule(["get", "list"], ["pods"])])])
    ctx = _ctx()
    res = execute(ctx)
    assert res["dangerous_roles"] == []
    ctx.finding.assert_not_called()
    assert res["counts"]["cluster_roles"] == 1


@patch(f"{MODULE}.client")
def test_partial_on_denied_list(mock_client):
    """OUTCOME: a 403 on one list call yields status=partial and records the denial."""
    _rbac_mock(mock_client, denied_call="list_cluster_role")
    res = execute(_ctx())
    assert res["status"] == "partial"
    assert "clusterroles" in res["denied"]


@patch(f"{MODULE}.client")
def test_finding_raised_for_dangerous(mock_client):
    """OUTCOME: ctx.finding fires when dangerous roles exist."""
    _rbac_mock(mock_client, cluster_roles=[_role("admin", [_rule(["impersonate"], ["users"])])])
    ctx = _ctx()
    execute(ctx)
    ctx.finding.assert_called_once()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
