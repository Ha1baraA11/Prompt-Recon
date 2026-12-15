"""Safe helpers for reading filesystem inputs."""

from __future__ import annotations

import os
import stat
from pathlib import Path


def read_regular_file_bytes(path: Path) -> bytes:
    """Read a regular file without blocking on special files or following a race to one."""
    try:
        link_info = path.lstat()
        target_info = path.stat() if stat.S_ISLNK(link_info.st_mode) else link_info
        if not stat.S_ISREG(target_info.st_mode):
            raise ValueError(f"not a regular file: {path}")
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags)
    except OSError as exc:
        detail = "dangling symlink" if isinstance(exc, FileNotFoundError) and path.is_symlink() else str(exc)
        raise ValueError(f"cannot read {path}: {detail}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"not a regular file: {path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
