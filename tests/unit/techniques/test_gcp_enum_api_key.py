from unittest.mock import MagicMock, patch

from quantum_mechanic.techniques.discovery.gcp_enum_api_key import PROBES, execute

_GET_PROBES = [p for p in PROBES if p["method"] == "GET"]
_POST_PROBES = [p for p in PROBES if p["method"] == "POST"]


def _ctx(active: bool | None = None) -> MagicMock:
    ctx = MagicMock()

    def _get_param(name: str, default=None):
        if name == "api_key":
            return "AIzaSyTESTKEY000000000000000000000000000"
        if name == "threads":
            return 1  # deterministic ordering for assertions
        if name == "active":
            return active
        return default

    ctx.get_param.side_effect = _get_param
    return ctx


class _FakeClient:
    """Records every HTTP verb/URL issued through the httpx.Client contextmanager."""

    calls: list[tuple[str, str]] = []

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def _resp(self) -> MagicMock:
        resp = MagicMock()
        resp.status_code = 200
        resp.text = ""
        return resp

    def get(self, url, *args, **kwargs):
        _FakeClient.calls.append(("GET", url))
        return self._resp()

    def post(self, url, *args, **kwargs):
        _FakeClient.calls.append(("POST", url))
        return self._resp()


class TestActiveGate:
    def test_default_run_is_get_only(self):
        """Safe-by-default: no POST probe is issued unless active=true (ATK-5)."""
        _FakeClient.calls = []
        with patch(
            "quantum_mechanic.techniques.discovery.gcp_enum_api_key.httpx.Client",
            _FakeClient,
        ):
            result = execute(_ctx())

        verbs = {verb for verb, _ in _FakeClient.calls}
        assert verbs == {"GET"}, "default run must not issue any POST probe"
        assert result["active"] is False
        assert result["probes_run"] == len(_GET_PROBES)
        assert result["probes_skipped"] == len(_POST_PROBES)
        # signupNewUser (user-creating) must never fire in the default run
        assert not any("signupNewUser" in url for _, url in _FakeClient.calls)

    def test_active_run_includes_post_probes(self):
        """active=true opts into the mutating/billable POST probes."""
        _FakeClient.calls = []
        with patch(
            "quantum_mechanic.techniques.discovery.gcp_enum_api_key.httpx.Client",
            _FakeClient,
        ):
            result = execute(_ctx(active=True))

        verbs = {verb for verb, _ in _FakeClient.calls}
        assert "POST" in verbs
        assert result["active"] is True
        assert result["probes_run"] == len(PROBES)
        assert result["probes_skipped"] == 0
        assert any("signupNewUser" in url for _, url in _FakeClient.calls)
