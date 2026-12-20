"""Unit tests for discovery/enum_k8s_permissions (mocked at ctx.session)."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from kubernetes.client.rest import ApiException

from quantum_mechanic.core.context import ExecutionContext
from quantum_mechanic.techniques.discovery.enum_k8s_permissions import execute

MODULE = "quantum_mechanic.techniques.discovery.enum_k8s_permissions"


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
    ctx.info = MagicMock()
    return ctx


def _rule(verbs, resources, api_groups=None):
    return SimpleNamespace(
        verbs=verbs,
        resources=resources,
        api_groups=api_groups if api_groups is not None else [""],
        resource_names=[],
    )


def test_unsupported_provider():
    """OUTCOME: a non-kubernetes provider is rejected."""
    ctx = _ctx()
    ctx.provider_name = "aws"
    res = execute(ctx)
    assert "not supported" in res["error"]


def test_no_session():
    """OUTCOME: missing api_client returns an error, not a crash."""
    res = execute(_ctx(session={}))
    assert res["error"] == "No active Kubernetes session."


@patch(f"{MODULE}.client")
def test_flags_dangerous_rules(mock_client):
    """OUTCOME: secret-read and wildcard rules are flagged and raise a finding."""
    review = SimpleNamespace(
        status=SimpleNamespace(
            resource_rules=[
                _rule(["get", "list"], ["secrets"]),  # dangerous (secret read)
                _rule(["get"], ["pods"]),  # benign
                _rule(["*"], ["*"]),  # dangerous (wildcard)
            ],
            non_resource_rules=[],
            incomplete=False,
        )
    )
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.return_value = (
        review
    )

    res = execute(_ctx(params={"namespace": "kube-system"}))

    assert res["status"] == "success"
    assert res["namespace"] == "kube-system"
    assert len(res["resource_rules"]) == 3
    assert len(res["dangerous"]) == 2


@patch(f"{MODULE}.client")
def test_finding_raised_for_dangerous(mock_client):
    """OUTCOME: ctx.finding is called when dangerous grants exist."""
    review = SimpleNamespace(
        status=SimpleNamespace(
            resource_rules=[_rule(["*"], ["*"])],
            non_resource_rules=[],
            incomplete=False,
        )
    )
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.return_value = (
        review
    )
    ctx = _ctx()
    execute(ctx)
    ctx.finding.assert_called_once()


@patch(f"{MODULE}.client")
def test_benign_rules_no_finding(mock_client):
    """OUTCOME: only benign rules → success, no finding, empty dangerous list."""
    review = SimpleNamespace(
        status=SimpleNamespace(
            resource_rules=[_rule(["get"], ["pods"]), _rule(["list"], ["configmaps"])],
            non_resource_rules=[],
            incomplete=False,
        )
    )
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.return_value = (
        review
    )
    ctx = _ctx()
    res = execute(ctx)
    assert res["dangerous"] == []
    ctx.finding.assert_not_called()


@patch(f"{MODULE}.client")
def test_self_review_grants_not_flagged(mock_client):
    """OUTCOME: the universal self-review grants every principal holds are NOT a finding."""
    review = SimpleNamespace(
        status=SimpleNamespace(
            resource_rules=[
                # These are granted to every authenticated identity by the
                # default system roles — must not cry wolf.
                _rule(["create"], ["selfsubjectrulesreviews", "selfsubjectaccessreviews"]),
                _rule(["create"], ["selfsubjectreviews"]),
                _rule(["get"], ["pods"]),
            ],
            non_resource_rules=[],
            incomplete=False,
        )
    )
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.return_value = (
        review
    )
    ctx = _ctx()
    res = execute(ctx)
    assert res["dangerous"] == []
    ctx.finding.assert_not_called()


@patch(f"{MODULE}.client")
def test_rbac_write_is_flagged(mock_client):
    """OUTCOME: create on rbac objects (privilege escalation) IS flagged."""
    review = SimpleNamespace(
        status=SimpleNamespace(
            resource_rules=[_rule(["create"], ["clusterrolebindings"])],
            non_resource_rules=[],
            incomplete=False,
        )
    )
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.return_value = (
        review
    )
    res = execute(_ctx())
    assert len(res["dangerous"]) == 1


@patch(f"{MODULE}.client")
def test_non_resource_rules_parsed(mock_client):
    """OUTCOME: non-resource rules are read via the mangled non_resource_ur_ls attr."""
    nrr = SimpleNamespace(verbs=["get"], non_resource_ur_ls=["/healthz", "/version"])
    review = SimpleNamespace(
        status=SimpleNamespace(
            resource_rules=[], non_resource_rules=[nrr], incomplete=False
        )
    )
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.return_value = (
        review
    )
    res = execute(_ctx())
    assert res["non_resource_rules"] == [{"verbs": "get", "non_resource_urls": "/healthz,/version"}]


@patch(f"{MODULE}.client")
def test_api_error(mock_client):
    """OUTCOME: an API error returns status=error with the HTTP code."""
    mock_client.AuthorizationV1Api.return_value.create_self_subject_rules_review.side_effect = (
        ApiException(status=403, reason="Forbidden")
    )
    res = execute(_ctx())
    assert res["status"] == "error"
    assert "403" in res["error"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
