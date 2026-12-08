from unittest.mock import MagicMock, call, patch

from quantum_mechanic.techniques.collection.get_keyvault_secrets import execute

# Must match the verbatim string emitted by execute() (implicit concatenation
# yields the identical value).
DEPRECATION_MSG = (
    "collection/get_keyvault_secrets is deprecated and will be removed in a "
    "future release; use collection/get_secrets instead."
)


class TestGetKeyvaultSecretsDeprecation:
    """collection/get_keyvault_secrets is a deprecated alias of collection/get_secrets.

    It must warn once, then delegate to run_secret_collection, returning that
    handler's result unchanged — with the warning strictly before delegation.
    """

    def test_warns_then_delegates_to_get_secrets(self):
        ctx = MagicMock()
        warn = MagicMock()
        ctx.warn = warn

        manager = MagicMock()
        manager.attach_mock(warn, "warn")

        with patch(
            "quantum_mechanic.techniques.collection.get_keyvault_secrets.run_secret_collection"
        ) as mock_run:
            manager.attach_mock(mock_run, "run")
            result = execute(ctx)

        # Exact deprecation string, emitted exactly once.
        warn.assert_called_once_with(DEPRECATION_MSG)

        # The return value IS the delegated handler's return value (pass-through).
        assert result is mock_run.return_value

        # The warning fires BEFORE delegation.
        assert manager.mock_calls == [call.warn(DEPRECATION_MSG), call.run(ctx)]
