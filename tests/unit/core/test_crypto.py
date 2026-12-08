# ================================================================
# Tests for quantum_mechanic.core.crypto — Fernet encryption at rest
# ================================================================

from __future__ import annotations

import json
import stat
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import pytest

from quantum_mechanic.core.crypto import (
    _ensure_key,
    decrypt,
    encrypt,
    generate_key,
    is_encrypted,
    migrate_plaintext_credential,
    replace_key,
)


@pytest.fixture()
def key_path(tmp_path: Path) -> Path:
    """Return a fresh key file path inside a temp directory."""
    return tmp_path / ".key"


@pytest.fixture(autouse=True)
def _isolate_key_env(monkeypatch: pytest.MonkeyPatch, key_path: Path):
    """Ensure tests don't touch the real ~/.quantum_mechanic/.key."""
    monkeypatch.setenv("QM_KEY_FILE", str(key_path))


class TestKeyGeneration:
    """Key lifecycle — generation, permissions, idempotency."""

    def test_key_generated_on_first_use(self, key_path: Path):
        key = _ensure_key(key_path)
        assert key_path.exists()
        assert len(key) == 44  # Fernet key is 44 base64 chars

    def test_key_file_has_restrictive_permissions(self, key_path: Path):
        _ensure_key(key_path)
        mode = key_path.stat().st_mode
        # Owner read/write only (0o600).
        assert mode & 0o777 == stat.S_IRUSR | stat.S_IWUSR

    def test_key_is_stable_across_calls(self, key_path: Path):
        key1 = _ensure_key(key_path)
        key2 = _ensure_key(key_path)
        assert key1 == key2

    def test_parent_dir_created_if_missing(self, tmp_path: Path):
        nested = tmp_path / "deep" / "subdir" / ".key"
        key = _ensure_key(nested)
        assert nested.exists()
        assert len(key) == 44


class TestEnsureKeyConcurrency:
    """Repro for the verifier's finding: many concurrent first-use callers
    racing to generate the key must never crash and must never diverge
    from what's actually persisted on disk.

    Before the fix: every caller shared the exact same `.key.tmp` temp
    path with O_CREAT|O_TRUNC (no O_EXCL) and no lock, so two threads
    could both pass the `if path.exists()` check, both open/write the
    same tmp file, and one of the two `tmp_path.rename(path)` calls
    would raise FileNotFoundError because the other thread's rename
    already consumed the tmp file. Even on a "clean" race, the loser
    returned its own in-memory `key` instead of re-reading the winner's
    persisted file, so two threads could get different keys back.
    """

    def test_many_concurrent_first_use_callers_never_crash_and_agree(self, tmp_path: Path):
        fresh_key_path = tmp_path / "concurrent" / ".key"
        n_threads = 40

        results: list[bytes] = [b""] * n_threads
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def worker(i: int) -> None:
            try:
                results[i] = _ensure_key(fresh_key_path)
            except BaseException as exc:  # noqa: BLE001 — we want to see everything
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)

        assert not errors, f"_ensure_key() raised under concurrency: {errors!r}"
        assert fresh_key_path.exists()

        persisted = fresh_key_path.read_bytes().strip()
        for i, returned in enumerate(results):
            assert returned == persisted, (
                f"Thread {i} returned a key that diverges from the persisted "
                f"key file — silent credential-encryption corruption."
            )

    def test_many_concurrent_first_use_callers_via_threadpool(self, tmp_path: Path):
        """Same repro via ThreadPoolExecutor, run several trials — the
        original bug reproduced empirically in ~2/5 trials, so a single
        passing trial was not sufficient evidence of a fix."""
        for trial in range(5):
            fresh_key_path = tmp_path / f"trial-{trial}" / ".key"
            with ThreadPoolExecutor(max_workers=40) as pool:
                futures = [pool.submit(_ensure_key, fresh_key_path) for _ in range(40)]
                results = [f.result(timeout=30) for f in as_completed(futures)]

            persisted = fresh_key_path.read_bytes().strip()
            assert all(r == persisted for r in results), (
                f"Trial {trial}: a thread returned a key diverging from disk"
            )


class TestEncryptDecrypt:
    """Round-trip encryption and decryption."""

    def test_round_trip_simple_string(self, key_path: Path):
        secret = '{"access_key": "AKIAIOSFODNN7EXAMPLE"}'
        encrypted = encrypt(secret, key_path=key_path)
        decrypted = decrypt(encrypted, key_path=key_path)
        assert decrypted == secret

    def test_round_trip_unicode(self, key_path: Path):
        secret = '{"user": "jéssica@contoso.com", "note": "日本語テスト"}'
        encrypted = encrypt(secret, key_path=key_path)
        decrypted = decrypt(encrypted, key_path=key_path)
        assert decrypted == secret

    def test_round_trip_large_payload(self, key_path: Path):
        # Entra token stores can be several KB.
        secret = json.dumps({"token_store": {"tokens": ["x" * 2000]}})
        encrypted = encrypt(secret, key_path=key_path)
        decrypted = decrypt(encrypted, key_path=key_path)
        assert decrypted == secret

    def test_ciphertext_differs_from_plaintext(self, key_path: Path):
        secret = '{"key": "value"}'
        encrypted = encrypt(secret, key_path=key_path)
        assert encrypted != secret

    def test_ciphertext_is_different_each_time(self, key_path: Path):
        """Fernet includes a timestamp, so successive encryptions differ."""
        secret = "same-input"
        a = encrypt(secret, key_path=key_path)
        b = encrypt(secret, key_path=key_path)
        assert a != b  # Different timestamps

    def test_decrypt_with_wrong_key_raises(self, key_path: Path, tmp_path: Path):
        from cryptography.fernet import InvalidToken

        secret = "sensitive"
        encrypted = encrypt(secret, key_path=key_path)

        # Create a different key.
        other_key_path = tmp_path / "other.key"
        from cryptography.fernet import Fernet

        other_key_path.write_bytes(Fernet.generate_key())

        with pytest.raises(InvalidToken):
            decrypt(encrypted, key_path=other_key_path)


class TestGenerateAndReplaceKey:
    """Low-level primitives backing CredentialStore.rotate_key()."""

    def test_generate_key_is_unpersisted(self, key_path: Path):
        from cryptography.fernet import Fernet

        new_key = generate_key()
        assert not key_path.exists()
        Fernet(new_key)  # valid Fernet key — does not raise

    def test_replace_key_swaps_file_atomically(self, key_path: Path):
        old_key = _ensure_key(key_path)
        new_key = generate_key()
        assert new_key != old_key

        replace_key(new_key, key_path=key_path)
        assert key_path.read_bytes().strip() == new_key

        # Subsequent reads return the new key, not the old one.
        assert _ensure_key(key_path) == new_key

    def test_replace_key_rejects_garbage(self, key_path: Path):
        _ensure_key(key_path)
        with pytest.raises(ValueError):
            replace_key(b"not-a-valid-fernet-key", key_path=key_path)
        # Original key must be untouched by the rejected call.
        assert key_path.exists()

    def test_replace_key_creates_file_if_missing(self, key_path: Path):
        """replace_key() also works as the atomic write for a brand-new key."""
        new_key = generate_key()
        assert not key_path.exists()
        replace_key(new_key, key_path=key_path)
        assert key_path.read_bytes().strip() == new_key


class TestIsEncrypted:
    """Detection of encrypted vs plaintext data."""

    def test_fernet_ciphertext_detected(self, key_path: Path):
        encrypted = encrypt("test", key_path=key_path)
        assert is_encrypted(encrypted) is True

    def test_plaintext_json_not_detected(self):
        assert is_encrypted('{"profile_name": "default"}') is False

    def test_empty_string_not_detected(self):
        assert is_encrypted("") is False

    def test_short_string_not_detected(self):
        assert is_encrypted("gAAAAA_too_short") is False


class TestMigration:
    """Transparent migration of pre-encryption plaintext credentials."""

    def test_plaintext_gets_encrypted(self, key_path: Path):
        plaintext = '{"access_key": "AKIAIOSFODNN7EXAMPLE"}'
        result = migrate_plaintext_credential(plaintext, key_path=key_path)
        assert is_encrypted(result)
        assert decrypt(result, key_path=key_path) == plaintext

    def test_already_encrypted_passes_through(self, key_path: Path):
        secret = "some-secret"
        encrypted = encrypt(secret, key_path=key_path)
        result = migrate_plaintext_credential(encrypted, key_path=key_path)
        assert result == encrypted  # Unchanged


class TestCredentialStoreIntegration:
    """Verify CredentialStore actually encrypts/decrypts via the DB."""

    @pytest.fixture()
    def workspace(self, tmp_path: Path):
        from quantum_mechanic.core.workspace import Workspace

        return Workspace.create("crypto-test", workspace_dir=tmp_path)

    def test_stored_secret_is_encrypted_in_db(self, workspace, key_path: Path):
        """Secret written via add_credential is encrypted in the raw DB."""
        plaintext_secret = json.dumps({"access_key": "AKIAIOSFODNN7EXAMPLE"})
        cred_id = workspace.add_credential(
            provider="aws",
            credential_type="access_key",
            secret_data=plaintext_secret,
            friendly_name="test-cred",
        )

        # Read the raw DB value directly — bypass CredentialStore.
        raw_row = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (cred_id,)
        )
        raw_value = raw_row["secret_data"]

        # Must be encrypted (NOT plaintext).
        assert is_encrypted(raw_value), "secret_data in DB should be Fernet ciphertext"
        assert plaintext_secret not in raw_value

    def test_get_secret_returns_plaintext(self, workspace, key_path: Path):
        """get_credential_secret() transparently decrypts."""
        plaintext_secret = json.dumps({"profile_name": "pentester"})
        cred_id = workspace.add_credential(
            provider="aws",
            credential_type="access_key",
            secret_data=plaintext_secret,
            friendly_name="test-cred",
        )

        retrieved = workspace.get_credential_secret(cred_id)
        assert retrieved == plaintext_secret

    def test_update_secret_re_encrypts(self, workspace, key_path: Path):
        """update_credential_secret() encrypts the new value."""
        old_secret = json.dumps({"token": "old"})
        cred_id = workspace.add_credential(
            provider="entra",
            credential_type="refresh_token",
            secret_data=old_secret,
            friendly_name="test-entra",
        )

        new_secret = json.dumps({"token": "refreshed"})
        workspace.update_credential_secret(cred_id, new_secret)

        # Raw DB must be encrypted.
        raw = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (cred_id,)
        )["secret_data"]
        assert is_encrypted(raw)

        # Decrypted value must be the new secret.
        assert workspace.get_credential_secret(cred_id) == new_secret

    def test_plaintext_auto_migrated_on_read(self, workspace, key_path: Path):
        """Pre-encryption plaintext credentials are encrypted on first read."""
        plaintext = json.dumps({"profile_name": "legacy"})

        # Write plaintext directly to DB (simulating pre-encryption database).
        workspace.db.execute(
            """
            INSERT INTO credentials
                (provider, credential_type, friendly_name, secret_data, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("aws", "access_key", "legacy-cred", plaintext, "active"),
        )
        workspace.db.commit()
        row = workspace.db.fetchone(
            "SELECT id FROM credentials WHERE friendly_name = ?", ("legacy-cred",)
        )
        cred_id = row["id"]

        # First read should return plaintext and encrypt in-place.
        retrieved = workspace.get_credential_secret(cred_id)
        assert retrieved == plaintext

        # Raw DB should now be encrypted.
        raw = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (cred_id,)
        )["secret_data"]
        assert is_encrypted(raw), "Plaintext credential should be auto-encrypted after first read"


class TestRotateKeySqlite:
    """CredentialStore.rotate_key() — sqlite3 backend."""

    @pytest.fixture()
    def workspace(self, tmp_path: Path):
        from quantum_mechanic.core.workspace import Workspace

        return Workspace.create("rotate-test", workspace_dir=tmp_path)

    def test_rotate_re_encrypts_all_credentials_under_new_key(self, workspace, key_path: Path):
        secrets = [
            json.dumps({"access_key": f"AKIA{i:016d}"}) for i in range(5)
        ]
        cred_ids = [
            workspace.add_credential(
                provider="aws",
                credential_type="access_key",
                secret_data=s,
                friendly_name=f"cred-{i}",
            )
            for i, s in enumerate(secrets)
        ]

        old_key = key_path.read_bytes().strip()

        rotated = workspace._credentials.rotate_key()
        assert rotated == len(secrets)

        new_key = key_path.read_bytes().strip()
        assert new_key != old_key, "Key file must actually change after rotation"

        # Every credential decrypts correctly under the new (now active) key.
        for cred_id, expected in zip(cred_ids, secrets, strict=True):
            assert workspace.get_credential_secret(cred_id) == expected

        # Raw DB rows no longer decrypt under the old key.
        from cryptography.fernet import Fernet, InvalidToken

        old_fernet = Fernet(old_key)
        for cred_id in cred_ids:
            raw = workspace.db.fetchone(
                "SELECT secret_data FROM credentials WHERE id = ?", (cred_id,)
            )["secret_data"]
            assert is_encrypted(raw)
            with pytest.raises(InvalidToken):
                old_fernet.decrypt(raw.encode("ascii"))

    def test_rotate_migrates_plaintext_rows_too(self, workspace, key_path: Path):
        """A pre-encryption plaintext row survives rotation re-encrypted
        under the new key (rotation doubles as migration)."""
        plaintext = json.dumps({"profile_name": "legacy"})
        workspace.db.execute(
            """
            INSERT INTO credentials
                (provider, credential_type, friendly_name, secret_data, status)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("aws", "access_key", "legacy-cred", plaintext, "active"),
        )
        workspace.db.commit()
        row = workspace.db.fetchone(
            "SELECT id FROM credentials WHERE friendly_name = ?", ("legacy-cred",)
        )
        cred_id = row["id"]

        workspace._credentials.rotate_key()

        raw = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (cred_id,)
        )["secret_data"]
        assert is_encrypted(raw)
        assert workspace.get_credential_secret(cred_id) == plaintext

    def test_rotate_with_no_credentials_still_swaps_key(self, workspace, key_path: Path):
        # No credential has been written yet, so the key file hasn't been
        # lazily generated — rotation must still succeed and produce one.
        assert not key_path.exists()
        rotated = workspace._credentials.rotate_key()
        assert rotated == 0
        assert key_path.exists()

    def test_rotate_aborts_cleanly_on_decrypt_failure(
        self, workspace, key_path: Path, tmp_path: Path
    ):
        """If a row can't be decrypted under the current key (corrupt
        ciphertext), rotation must raise and leave the key file AND all
        other credentials' secret_data completely untouched — no partial
        rotation."""
        good_secret = json.dumps({"access_key": "AKIAGOOD"})
        good_id = workspace.add_credential(
            provider="aws",
            credential_type="access_key",
            secret_data=good_secret,
            friendly_name="good",
        )

        # Plant a corrupt "encrypted" row — looks encrypted (right prefix,
        # right length) but won't decrypt under the real key.
        bogus = "gAAAAA" + ("A" * 94)
        bad_id_row = workspace.db.fetchone(
            """
            INSERT INTO credentials
                (provider, credential_type, friendly_name, secret_data, status)
            VALUES (?, ?, ?, ?, ?)
            RETURNING id
            """,
            ("aws", "access_key", "corrupt", bogus, "active"),
        )
        workspace.db.commit()
        bad_id = bad_id_row[0]
        assert is_encrypted(bogus)

        key_before = key_path.read_bytes().strip()
        good_raw_before = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (good_id,)
        )["secret_data"]

        from cryptography.fernet import InvalidToken

        with pytest.raises(InvalidToken):
            workspace._credentials.rotate_key()

        # Nothing changed: key file, good row, corrupt row all untouched.
        assert key_path.read_bytes().strip() == key_before
        good_raw_after = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (good_id,)
        )["secret_data"]
        assert good_raw_after == good_raw_before
        bad_raw_after = workspace.db.fetchone(
            "SELECT secret_data FROM credentials WHERE id = ?", (bad_id,)
        )["secret_data"]
        assert bad_raw_after == bogus
        # And the good credential still decrypts fine under the untouched key.
        assert workspace.get_credential_secret(good_id) == good_secret
