# ================================================================
# MODULE: quantum_mechanic.core.crypto
# ----------------------------------------------------------------
# PURPOSE:   Encryption-at-rest for credential secret_data using
#            Fernet symmetric encryption (AES-128-CBC + HMAC-SHA256).
#
# DESIGN:    A machine-local key file is generated on first use and
#            stored at ~/.quantum_mechanic/.key with 0o600 perms.
#            The key is a URL-safe base64-encoded 32-byte Fernet key.
#
#            All credential secret_data passes through encrypt() on
#            write and decrypt() on read. The CredentialStore is the
#            only consumer — no other module touches ciphertext.
#
#            Key lifecycle:
#              - Generated automatically on first credential write, guarded
#                by a cross-process/cross-thread FileLock so concurrent
#                first-use callers (e.g. qmd's threaded request handlers)
#                never race on key generation.
#              - Never leaves the operator's machine.
#              - rotate_key() re-encrypts all credentials with a new
#                key (operator-initiated, e.g. after a compromise). See
#                CredentialStore.rotate_key() in core/store/credentials.py
#                for the driver that re-encrypts stored rows; crypto.py's
#                rotate_key() handles only the key-file side.
#
# MIGRATION: Existing plaintext credentials are detected by
#            is_encrypted() and auto-encrypted on first read via
#            migrate_plaintext_credential().
#
# SECURITY:  The threat model is "attacker gets the .db file but
#            not the operator's home directory." This prevents
#            credential harvesting from workspace backups, shared
#            drives, or leaked engagement artifacts. It does NOT
#            protect against an attacker with full access to the
#            operator's machine — that requires a hardware-backed
#            key (e.g., macOS Keychain, TPM) which is a future item.
# ================================================================

from __future__ import annotations

import contextlib
import logging
import os
import stat
import uuid
from pathlib import Path

from cryptography.fernet import Fernet
from filelock import FileLock

logger = logging.getLogger(__name__)

# ----------------------------------------------------------------
# Fernet ciphertext always starts with "gAAAAA" (base64-encoded
# version byte 0x80 + 8-byte timestamp). We use this prefix to
# detect encrypted vs plaintext data, avoiding a separate column.
# ----------------------------------------------------------------
_FERNET_PREFIX = "gAAAAA"

# ----------------------------------------------------------------
# Default key file location. Override with QM_KEY_FILE env var
# (primarily for tests).
# ----------------------------------------------------------------


def _default_key_path() -> Path:
    env = os.environ.get("QM_KEY_FILE")
    if env:
        return Path(env)
    return Path.home() / ".quantum_mechanic" / ".key"


def _read_key(path: Path) -> bytes:
    """Read and validate the key file at ``path``.

    Raises:
        ValueError: If the file exists but is too short to be a real key.
    """
    key = path.read_bytes().strip()
    if len(key) < 32:
        raise ValueError(
            f"Key file {path} is too short ({len(key)} bytes). "
            "Expected a 44-byte URL-safe base64 Fernet key. "
            "Delete the file and QM will generate a new one."
        )
    return key


def _write_key_atomic(path: Path, key: bytes) -> None:
    """Write ``key`` to ``path`` atomically via a unique temp file + rename.

    The temp file name includes the PID and a UUID so that even without
    external locking, two concurrent writers can never collide on the
    same temp path (defense in depth — callers should still hold a
    `FileLock` around the read-check-generate-write-rename sequence;
    see `_ensure_key`).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(str(path.parent), stat.S_IRWXU)  # 0o700 — best-effort.

    tmp_name = f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    tmp_path = path.parent / tmp_name
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    try:
        os.replace(str(tmp_path), str(path))
    except Exception:
        # Best-effort cleanup if the rename itself failed.
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _ensure_key(key_path: Path | None = None) -> bytes:
    """Return the Fernet key, generating it on first use.

    The key file is created with mode 0o600 (owner-only read/write).
    The parent directory is created with mode 0o700 if it doesn't exist.

    The whole read-check-generate-write-rename sequence is guarded by a
    `filelock.FileLock` (process- and thread-safe) on a sibling
    `<key>.key.lock` file, with double-checked locking so a caller that
    loses the race to generate the key simply re-reads what the winner
    persisted. The key this function returns is **always** read back
    from disk after any generation/rename, never the in-memory value
    produced by this call — so two racing callers can never receive
    keys that differ from each other or from what is actually
    persisted on disk.

    Returns:
        32-byte URL-safe base64-encoded Fernet key.
    """
    path = key_path or _default_key_path()

    # Fast path: no locking needed to read an already-materialized key.
    if path.exists():
        return _read_key(path)

    # Slow path: the key doesn't exist yet (or didn't, a moment ago).
    # Serialize generation across threads and processes.
    path.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(str(path.parent), stat.S_IRWXU)  # 0o700 — best-effort.

    lock_path = path.with_suffix(".key.lock")
    with FileLock(str(lock_path), timeout=30):
        # Double-checked locking: another thread/process may have
        # generated the key while we were waiting for the lock.
        if path.exists():
            return _read_key(path)

        logger.info("Generating new encryption key at %s", path)
        key = Fernet.generate_key()
        _write_key_atomic(path, key)

        # Always return what's actually on disk, not the local `key`
        # variable — guarantees the returned key matches what every
        # other caller (and future reads) will see.
        return _read_key(path)


def _get_fernet(key_path: Path | None = None) -> Fernet:
    """Return a Fernet instance with the current key."""
    return Fernet(_ensure_key(key_path))


# ================================================================
# Public API
# ================================================================


def encrypt(plaintext: str, *, key_path: Path | None = None) -> str:
    """Encrypt a plaintext string for storage.

    Args:
        plaintext: The secret_data JSON string to encrypt.
        key_path:  Override the key file location (for tests).

    Returns:
        URL-safe base64-encoded Fernet token (always starts with
        ``gAAAAA``).
    """
    f = _get_fernet(key_path)
    return f.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt(ciphertext: str, *, key_path: Path | None = None) -> str:
    """Decrypt a Fernet token back to plaintext.

    Args:
        ciphertext: The encrypted string from the database.
        key_path:   Override the key file location (for tests).

    Returns:
        Original plaintext string.

    Raises:
        InvalidToken: If the ciphertext is tampered or the key is wrong.
    """
    f = _get_fernet(key_path)
    return f.decrypt(ciphertext.encode("ascii")).decode("utf-8")


def generate_key() -> bytes:
    """Generate a new, unpersisted Fernet key.

    Used by `CredentialStore.rotate_key()` to create the replacement
    key without touching the on-disk key file until every stored
    credential has been confirmed re-encrypted under it.
    """
    return Fernet.generate_key()


def replace_key(new_key: bytes, *, key_path: Path | None = None) -> None:
    """Atomically replace the persisted key file with ``new_key``.

    This is the key-file side of rotation only — it does not touch any
    stored credential. Callers (see `CredentialStore.rotate_key()`) MUST
    re-encrypt every stored credential under ``new_key`` and durably
    commit those writes *before* calling this, so that if the process
    dies partway through rotation, the key file still matches what's in
    the database.

    Guarded by the same `FileLock` as `_ensure_key()` so this can't race
    a concurrent first-use key generation or another rotation.

    Raises:
        ValueError: If ``new_key`` isn't a well-formed Fernet key.
    """
    # Validate up front — fail before touching anything on disk.
    Fernet(new_key)

    path = key_path or _default_key_path()
    lock_path = path.with_suffix(".key.lock")
    with FileLock(str(lock_path), timeout=30):
        _write_key_atomic(path, new_key)


def is_encrypted(value: str) -> bool:
    """Check if a value looks like Fernet ciphertext.

    Used to detect plaintext credentials from pre-encryption
    databases so they can be migrated transparently.

    Fernet tokens are always at least 100 bytes base64-encoded: the raw
    token is version(1) + timestamp(8) + IV(16) + ciphertext(>=16, one
    AES block minimum even for empty plaintext) + HMAC(32) = 73 bytes,
    which base64-encodes to 100 characters. Plaintext JSON credentials
    always start with '{' or '[', never 'gAAAAA'.
    """
    return value.startswith(_FERNET_PREFIX) and len(value) >= 100


def migrate_plaintext_credential(
    plaintext: str, *, key_path: Path | None = None
) -> str:
    """Encrypt a plaintext credential that was stored before encryption was enabled.

    Returns:
        The encrypted form. If the value is already encrypted, returns it unchanged.
    """
    if is_encrypted(plaintext):
        return plaintext
    return encrypt(plaintext, key_path=key_path)
