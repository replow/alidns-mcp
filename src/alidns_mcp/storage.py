"""Fail closed if the persistent state path is visible to other local users."""
import os
from pathlib import Path
import stat

from .config import SafeError


def private_database(path: str):
    if path == ':memory:':
        return
    target = Path(path)
    if not target.is_absolute():
        raise SafeError('ALIDNS_DB_PATH must be an absolute path')
    parent = target.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    info = parent.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SafeError('Database directory must be owned by the service user with permissions 0700')
    # NOFOLLOW + private directory prevent opening a symlink or a shared DB file.
    fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise SafeError('Database must be a private, single-link regular file with permissions 0600')
    finally:
        os.close(fd)
    for suffix in ('-wal', '-shm'):
        try:
            info = Path(str(target) + suffix).lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise SafeError('SQLite sidecar files must be private, owned by the service user and not links')
