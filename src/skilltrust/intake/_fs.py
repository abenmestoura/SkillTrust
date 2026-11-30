"""Read-only filesystem primitives shared by intake modes (TT-004).

Calls go through module-level names (`lstat`, `fstat`, `open_fd`) so tests can
inject faults. Nothing here opens a file for writing (ADR-021).
"""

from __future__ import annotations

import os
import stat

from .model import IntakeRejected

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOFOLLOW", 0)  # POSIX: never follow a final symlink
    | getattr(os, "O_NONBLOCK", 0)  # POSIX: a swapped-in FIFO cannot block us
    | getattr(os, "O_CLOEXEC", 0)
    | getattr(os, "O_NOINHERIT", 0)
)
_CHUNK = 64 * 1024

lstat = os.lstat
fstat = os.fstat
open_fd = os.open


def is_link_like(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    # Windows: junctions, symlinks, mount points and other reparse points.
    if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return bool(getattr(st, "st_reparse_tag", 0))


def identity(st: os.stat_result) -> tuple[int, int]:
    return (st.st_dev, st.st_ino)


def read_regular(
    abs_path: str, rel: str, expected: os.stat_result, limit: int, too_large_code: str = "file_too_large"
) -> bytes:
    """Read at most `limit` bytes from a regular file, verifying that the opened
    descriptor is the file that was lstat()ed (no swap, no link followed)."""
    fd = open_fd(abs_path, READ_FLAGS)
    try:
        st = fstat(fd)
        if not stat.S_ISREG(st.st_mode) or identity(st) != identity(expected):
            raise IntakeRejected("changed_during_intake", rel)
        chunks: list[bytes] = []
        remaining = limit + 1  # read one byte past the limit to detect overflow
        while remaining > 0:
            chunk = os.read(fd, min(_CHUNK, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > limit:
        raise IntakeRejected(too_large_code, rel)
    return data
