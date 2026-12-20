# ================================================================
# TESTS: CredentialStore — SQLAlchemy (ORM) path
# ----------------------------------------------------------------
# WHAT:   Tests the CredentialStore against the SQLAlchemy backend.
#         Exercises the same operations as test_credential_store.py
#         but with QM_DATABASE_URL set to a sqlite:// URL, which
#         forces the ORM code path instead of the raw sqlite3 path.
#
# WHY:    The ORM path must pass the same invariants as the sqlite3
#         path. This file is the "second dialect" of the store tests.
# ================================================================

import json

import pytest

from quantum_mechanic.core.crypto import is_encrypted
from quantum_mechanic.core.database import Database
from quantum_mechanic.core.store.credentials import CredentialStore


@pytest.fixture(autouse=True)
def _isolate_key_file(tmp_path, monkeypatch):
    """Never touch the real ~/.quantum_mechanic/.key from this test file."""
    monkeypatch.setenv("QM_KEY_FILE", str(tmp_path / "orm-encryption" / ".key"))


@pytest.fixture
def orm_store(tmp_path):
    """CredentialStore on the SQLAlchemy path.

    Sets QM_DATABASE_URL to a file-based SQLite URL so the ORM path
    is activated. The database is pre-migrated via Database.create so
    all tables exist and the workspace FK is satisfied.
    """
    db = Database.create("orm-test", tmp_path)
    url = f"sqlite:///{db.db_path}"

    # Activate the ORM path for this test
    with pytest.MonkeyPatch().context() as mp:
        mp.setenv("QM_DATABASE_URL", url)
        store = CredentialStore(db, _get_workspace_id(db))
        yield store

    db.close()


def _raw_orm_secret(orm_store: CredentialStore, cred_id: int) -> str | None:
    """Read secret_data straight off the ORM row, bypassing get_secret()."""
    from quantum_mechanic.core.orm.tables import CredentialRow

    with orm_store._SessionLocal() as session:
        row = session.get(CredentialRow, cred_id)
        return row.secret_data if row else None


def _get_workspace_id(db: Database) -> str:
    row = db.fetchone("SELECT id FROM workspace WHERE name = 'orm-test'")
    return row["id"]


# ================================================================
# add — ORM path
# ================================================================

class TestCredentialStoreORMAdd:
    def test_returns_integer_id(self, orm_store):
        cred_id = orm_store.add(
            provider="aws",
            credential_type="access_key",
            secret_data='{"key": "AKIA"}',
        )
        assert isinstance(cred_id, int)
        assert cred_id >= 1

    def test_sequential_ids_are_unique(self, orm_store):
        id1 = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        id2 = orm_store.add(provider="azure", credential_type="sp", secret_data="{}")
        assert id1 != id2

    def test_optional_fields_default_to_none(self, orm_store):
        cred_id = orm_store.add(provider="gcp", credential_type="sa_key", secret_data="{}")
        cred = orm_store.get(cred_id)
        assert cred.friendly_name is None
        assert cred.principal_id is None
        assert cred.expires_at is None
        assert cred.auto_refresh is False


# ================================================================
# get / secret isolation — ORM path
# ================================================================

class TestCredentialStoreORMGet:
    def test_get_existing_returns_credential(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        cred = orm_store.get(cred_id)
        assert cred is not None
        assert cred.id == cred_id
        assert cred.provider == "aws"

    def test_get_missing_returns_none(self, orm_store):
        assert orm_store.get(99999) is None

    def test_get_does_not_expose_secret(self, orm_store):
        cred_id = orm_store.add(
            provider="aws",
            credential_type="access_key",
            secret_data='{"secret": "TOP_SECRET"}',
        )
        cred = orm_store.get(cred_id)
        assert not hasattr(cred, "secret_data")

    def test_get_secret_returns_raw_secret(self, orm_store):
        payload = json.dumps({"secret_access_key": "s3cr3t"})
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data=payload)
        assert orm_store.get_secret(cred_id) == payload

    def test_get_secret_missing_returns_none(self, orm_store):
        assert orm_store.get_secret(99999) is None


# ================================================================
# encryption at rest — ORM path
# ----------------------------------------------------------------
# WHY: the verifier found _add_orm()/_update_secret_orm()/_get_secret_orm()
# bypassed encrypt()/decrypt()/is_encrypted() entirely, storing and
# returning plaintext secret_data on the production qmd (PostgreSQL)
# control-plane path. These tests pin the fix: the raw ORM row must be
# Fernet ciphertext, and only CredentialStore's public API decrypts it.
# ================================================================

class TestCredentialStoreORMEncryption:
    def test_add_stores_ciphertext_not_plaintext(self, orm_store):
        plaintext = json.dumps({"access_key": "AKIAIOSFODNN7EXAMPLE"})
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data=plaintext)

        raw = _raw_orm_secret(orm_store, cred_id)
        assert is_encrypted(raw), "ORM row secret_data must be Fernet ciphertext"
        assert plaintext not in raw

    def test_get_secret_transparently_decrypts(self, orm_store):
        plaintext = json.dumps({"profile_name": "pentester"})
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data=plaintext)
        assert orm_store.get_secret(cred_id) == plaintext

    def test_update_secret_re_encrypts(self, orm_store):
        old_secret = json.dumps({"token": "old"})
        cred_id = orm_store.add(
            provider="entra", credential_type="refresh_token", secret_data=old_secret
        )

        new_secret = json.dumps({"token": "refreshed"})
        orm_store.update_secret(cred_id, new_secret)

        raw = _raw_orm_secret(orm_store, cred_id)
        assert is_encrypted(raw)
        assert new_secret not in raw
        assert orm_store.get_secret(cred_id) == new_secret

    def test_plaintext_row_auto_migrated_on_read(self, orm_store):
        """Simulate a pre-fix plaintext row (written directly, bypassing
        add()) and confirm get_secret() migrates it in place, same as
        the sqlite3 path's migrate_plaintext_credential()."""
        from quantum_mechanic.core.orm.tables import CredentialRow

        plaintext = json.dumps({"profile_name": "legacy"})
        with orm_store._SessionLocal() as session:
            row = CredentialRow(
                provider="aws",
                credential_type="access_key",
                secret_data=plaintext,
                friendly_name="legacy-cred",
            )
            session.add(row)
            session.commit()
            session.refresh(row)
            cred_id = row.id

        retrieved = orm_store.get_secret(cred_id)
        assert retrieved == plaintext

        raw_after = _raw_orm_secret(orm_store, cred_id)
        assert is_encrypted(raw_after), (
            "Plaintext ORM row should be auto-encrypted after first read"
        )


# ================================================================
# rotate_key — ORM path
# ================================================================

class TestCredentialStoreORMRotateKey:
    def test_rotate_re_encrypts_all_rows_under_new_key(self, orm_store, tmp_path):
        key_path = tmp_path / "orm-encryption" / ".key"

        secrets = [json.dumps({"access_key": f"AKIA{i:016d}"}) for i in range(4)]
        cred_ids = [
            orm_store.add(provider="aws", credential_type="access_key", secret_data=s)
            for s in secrets
        ]

        old_key = key_path.read_bytes().strip()
        rotated = orm_store.rotate_key()
        assert rotated == len(secrets)

        new_key = key_path.read_bytes().strip()
        assert new_key != old_key

        for cred_id, expected in zip(cred_ids, secrets, strict=True):
            assert orm_store.get_secret(cred_id) == expected

        from cryptography.fernet import Fernet, InvalidToken

        old_fernet = Fernet(old_key)
        for cred_id in cred_ids:
            raw = _raw_orm_secret(orm_store, cred_id)
            assert is_encrypted(raw)
            with pytest.raises(InvalidToken):
                old_fernet.decrypt(raw.encode("ascii"))

    def test_rotate_aborts_cleanly_on_decrypt_failure(self, orm_store, tmp_path):
        from quantum_mechanic.core.orm.tables import CredentialRow

        key_path = tmp_path / "orm-encryption" / ".key"

        good_secret = json.dumps({"access_key": "AKIAGOOD"})
        good_id = orm_store.add(
            provider="aws", credential_type="access_key", secret_data=good_secret
        )

        bogus = "gAAAAA" + ("A" * 94)
        assert is_encrypted(bogus)
        with orm_store._SessionLocal() as session:
            row = CredentialRow(provider="aws", credential_type="access_key", secret_data=bogus)
            session.add(row)
            session.commit()

        key_before = key_path.read_bytes().strip()
        good_raw_before = _raw_orm_secret(orm_store, good_id)

        from cryptography.fernet import InvalidToken

        with pytest.raises(InvalidToken):
            orm_store.rotate_key()

        assert key_path.read_bytes().strip() == key_before
        assert _raw_orm_secret(orm_store, good_id) == good_raw_before
        assert orm_store.get_secret(good_id) == good_secret


# ================================================================
# list — ORM path
# ================================================================

class TestCredentialStoreORMList:
    def test_returns_all_when_no_filters(self, orm_store):
        orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.add(provider="azure", credential_type="sp", secret_data="{}")
        assert len(orm_store.list()) == 2

    def test_filter_by_provider(self, orm_store):
        orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.add(provider="gcp", credential_type="sa_key", secret_data="{}")
        results = orm_store.list(provider="gcp")
        assert len(results) == 1
        assert results[0].provider == "gcp"

    def test_filter_by_status(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.add(provider="azure", credential_type="sp", secret_data="{}")
        orm_store.update_status(cred_id, "expired")
        active = orm_store.list(status="active")
        assert len(active) == 1
        assert active[0].provider == "azure"

    def test_ordered_by_id(self, orm_store):
        for provider in ("aws", "gcp", "azure"):
            orm_store.add(provider=provider, credential_type="t", secret_data="{}")
        ids = [c.id for c in orm_store.list()]
        assert ids == sorted(ids)


# ================================================================
# update_status — ORM path
# ================================================================

class TestCredentialStoreORMUpdateStatus:
    def test_status_changes(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.update_status(cred_id, "expired")
        assert orm_store.get(cred_id).status == "expired"

    def test_multiple_transitions(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        for status in ("active", "expired", "revoked"):
            orm_store.update_status(cred_id, status)
            assert orm_store.get(cred_id).status == status


# ================================================================
# update_principal — ORM path
# ================================================================

class TestCredentialStoreORMUpdatePrincipal:
    def test_links_principal_id(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.update_principal(cred_id, "arn:aws:iam::123:user/alice")
        assert orm_store.get(cred_id).principal_id == "arn:aws:iam::123:user/alice"

    def test_updates_friendly_name_when_provided(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.update_principal(cred_id, "arn::user/bob", friendly_name="bob")
        assert orm_store.get(cred_id).friendly_name == "bob"


# ================================================================
# delete — ORM path
# ================================================================

class TestCredentialStoreORMDelete:
    def test_delete_existing_returns_true(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        assert orm_store.delete(cred_id) is True

    def test_deleted_credential_not_retrievable(self, orm_store):
        cred_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        orm_store.delete(cred_id)
        assert orm_store.get(cred_id) is None

    def test_delete_missing_returns_false(self, orm_store):
        assert orm_store.delete(99999) is False

    def test_delete_nulls_derived_from_fk(self, orm_store):
        parent_id = orm_store.add(provider="aws", credential_type="access_key", secret_data="{}")
        child_id = orm_store.add(
            provider="aws",
            credential_type="role_session",
            secret_data="{}",
            derived_from_id=parent_id,
        )
        orm_store.delete(parent_id)
        child = orm_store.get(child_id)
        assert child is not None
        assert child.derived_from_id is None
