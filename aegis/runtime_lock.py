"""Process-wide AEGIS database lock for API and offline maintenance commands."""
import fcntl
import os
import stat
from pathlib import Path


class RuntimeLockError(RuntimeError):
    """Another AEGIS process owns the database runtime lock."""


class RuntimeLock:
    def __init__(self, fd, path):
        self.fd = fd
        self.path = Path(path)

    def close(self):
        if self.fd is None:
            return
        fd, self.fd = self.fd, None
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False


def acquire_runtime_lock(database_path, *, blocking=False):
    """Acquire an exclusive non-inheritable lock tied to the database path."""
    database = Path(database_path)
    if database.is_symlink():
        raise RuntimeLockError("Database path must not be a symlink.")
    parent = database.parent
    current = parent
    while current != current.parent:
        if current.is_symlink():
            raise RuntimeLockError("Database path ancestry must not contain symlinks.")
        current = current.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise RuntimeLockError("Could not secure the database lock directory.") from exc

    lock_path = database.with_name(database.name + ".runtime.lock")
    if lock_path.is_symlink():
        raise RuntimeLockError("Runtime lock path must not be a symlink.")
    flags = os.O_CREAT | os.O_RDWR
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise RuntimeLockError("Could not open the AEGIS runtime lock.") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeLockError("Runtime lock must be a regular file.")
        os.fchmod(fd, 0o600)
        operation = fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, operation)
        except BlockingIOError as exc:
            raise RuntimeLockError(
                "Another AEGIS API or maintenance process is using the database."
            ) from exc
        os.set_inheritable(fd, False)
        return RuntimeLock(fd, lock_path)
    except Exception:
        os.close(fd)
        raise
