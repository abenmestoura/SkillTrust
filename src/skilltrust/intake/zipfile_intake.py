"""Bounded, strict, in-memory ZIP intake (ST-003, ADR-021; TT-001..TT-003).

The standard library `zipfile` module is deliberately not used to parse the
archive: it tolerates prepended data, duplicate names and other ambiguities
that let the scanned content differ from what another unzip tool would install
(parser differential, TT-003). This parser accepts only an unambiguous subset:

* exactly one end-of-central-directory record, ending exactly at end of input,
  whose comment does not contain another EOCD signature;
* single disk, no ZIP64 (unnecessary within intake limits; rejected outright);
* local entries tiling the bytes [0, central directory) exactly: no leading
  data, gaps, overlaps or trailing data;
* local headers consistent with the central directory (name, flags, method,
  CRC and sizes, or a data descriptor that unambiguously matches);
* methods store (0) and deflate (8) only; no encryption;
* names flagged UTF-8, or pure ASCII; Info-ZIP Unicode Path fields must agree;
* no symlinks or special files in Unix mode bits, no Windows reparse points.

Nothing is extracted to disk. Decompression output is bounded by the declared
size, which is itself bounded by policy limits, and must match it exactly.
"""

from __future__ import annotations

import hashlib
import os
import stat
import struct
import time
import unicodedata
import zlib
from dataclasses import dataclass
from typing import Callable

from . import _fs
from .model import IntakeError, IntakeRejected, IntakeUsageError, Limits, Signal, Snapshot, SnapshotFile
from .paths import CollisionIndex, PathRejected, check_relpath

_SIG_LOCAL = 0x04034B50
_SIG_CENTRAL = 0x02014B50
_SIG_EOCD = 0x06054B50
_SIG_DESCRIPTOR = 0x08074B50
_EOCD = struct.Struct("<IHHHHIIH")  # 22 bytes
_CENTRAL = struct.Struct("<IHHHHHHIIIHHHHHII")  # 46 bytes
_LOCAL = struct.Struct("<IHHHHHIIIHH")  # 30 bytes
_MAX_COMMENT = 0xFFFF

_FLAG_ENCRYPTED = 0x0001
_FLAG_DESCRIPTOR = 0x0008
_FLAG_STRONG_ENCRYPTION = 0x0040
_FLAG_UTF8 = 0x0800
_FLAG_MASKED_HEADER = 0x2000
_ALLOWED_METHODS = {0: "store", 8: "deflate"}

_EXTRA_ZIP64 = 0x0001
_EXTRA_UNICODE_PATH = 0x7075

_HOST_UNIX = 3
_DOS_DIRECTORY = 0x10
_DOS_REPARSE_POINT = 0x400

# Magic numbers of archive formats that are kept as opaque blobs (never expanded).
_NESTED_MAGIC = (
    (0, b"PK\x03\x04"),
    (0, b"PK\x05\x06"),
    (0, b"\x1f\x8b"),  # gzip
    (0, b"BZh"),  # bzip2
    (0, b"\xfd7zXZ\x00"),  # xz
    (0, b"7z\xbc\xaf\x27\x1c"),
    (0, b"Rar!\x1a\x07"),
    (0, b"\x28\xb5\x2f\xfd"),  # zstd
    (257, b"ustar"),  # tar
)


def _reject(code: str, path: str | None = None, detail: str = "") -> IntakeRejected:
    return IntakeRejected(code, path, detail)


@dataclass(frozen=True, slots=True)
class _Central:
    name_raw: bytes
    name: str
    made_by: int
    flags: int
    method: int
    crc: int
    csize: int
    usize: int
    external: int
    offset: int


def _parse_extra(extra: bytes, where: str) -> dict[int, bytes]:
    fields: dict[int, bytes] = {}
    pos = 0
    while pos < len(extra):
        if pos + 4 > len(extra):
            raise _reject("bad_extra_field", where)
        header_id, size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        if pos + size > len(extra):
            raise _reject("bad_extra_field", where)
        if header_id in fields:
            raise _reject("bad_extra_field", where, "duplicate extra field")
        fields[header_id] = extra[pos : pos + size]
        pos += size
    if _EXTRA_ZIP64 in fields:
        raise _reject("zip64_unsupported", where)
    return fields


def _decode_name(raw: bytes, flags: int, extra: dict[int, bytes]) -> str:
    where = raw.decode("ascii", "backslashreplace")
    if flags & _FLAG_UTF8:
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _reject("bad_name_encoding", where) from None
    else:
        # Without the UTF-8 flag, tools disagree (CP437 vs local code page):
        # only ASCII is unambiguous.
        if not raw.isascii():
            raise _reject("ambiguous_name_encoding", where)
        name = raw.decode("ascii")
    unicode_path = extra.get(_EXTRA_UNICODE_PATH)
    if unicode_path is not None:
        # version(1) + crc32 of the header name(4) + UTF-8 name
        if len(unicode_path) < 5 or unicode_path[0] != 1:
            raise _reject("bad_extra_field", where)
        if unicode_path[5:] != name.encode("utf-8"):
            raise _reject("ambiguous_name_encoding", where, "Unicode Path field disagrees")
    return name


def _find_eocd(data: bytes) -> int:
    if len(data) < _EOCD.size:
        raise _reject("not_a_zip")
    low = max(0, len(data) - _EOCD.size - _MAX_COMMENT)
    candidates = []
    pos = data.rfind(b"PK\x05\x06", low)
    while pos != -1:
        if pos + _EOCD.size <= len(data):
            comment_len = struct.unpack_from("<H", data, pos + 20)[0]
            if pos + _EOCD.size + comment_len == len(data):
                candidates.append(pos)
        pos = data.rfind(b"PK\x05\x06", low, pos)
    if not candidates:
        if data.rfind(b"PK\x05\x06", low) != -1:
            raise _reject("trailing_data")
        raise _reject("not_a_zip")
    if len(candidates) > 1:
        raise _reject("ambiguous_eocd")
    return candidates[0]


def _read_central(data: bytes, limits: Limits) -> tuple[list[_Central], int]:
    eocd = _find_eocd(data)
    sig, disk, cd_disk, n_disk, n_total, cd_size, cd_offset, _ = _EOCD.unpack_from(data, eocd)
    if 0xFFFF in (disk, cd_disk, n_disk, n_total) or 0xFFFFFFFF in (cd_size, cd_offset):
        raise _reject("zip64_unsupported")
    if disk != 0 or cd_disk != 0 or n_disk != n_total:
        raise _reject("multi_disk")
    if b"PK\x05\x06" in data[eocd + _EOCD.size :]:
        raise _reject("ambiguous_eocd", detail="EOCD signature inside comment")
    if cd_offset + cd_size != eocd:
        # Bytes between the central directory and the EOCD (e.g. a ZIP64
        # locator or a shifted self-extractor) are not accepted.
        raise _reject("unexpected_data", detail="central directory does not end at EOCD")
    if n_total > 2 * limits.max_files:
        raise _reject("too_many_entries")

    entries: list[_Central] = []
    pos = cd_offset
    for _ in range(n_total):
        if pos + _CENTRAL.size > eocd:
            raise _reject("central_directory_mismatch")
        (sig, made_by, _needed, flags, method, _mtime, _mdate, crc, csize, usize,
         n_len, e_len, c_len, disk_start, _internal, external, offset) = _CENTRAL.unpack_from(data, pos)
        if sig != _SIG_CENTRAL:
            raise _reject("central_directory_mismatch")
        pos += _CENTRAL.size
        end = pos + n_len + e_len + c_len
        if end > eocd:
            raise _reject("central_directory_mismatch")
        name_raw = data[pos : pos + n_len]
        where = name_raw.decode("ascii", "backslashreplace")
        extra = _parse_extra(data[pos + n_len : pos + n_len + e_len], where)
        pos = end
        if 0xFFFFFFFF in (csize, usize, offset) or disk_start == 0xFFFF:
            raise _reject("zip64_unsupported", where)
        if disk_start != 0:
            raise _reject("multi_disk", where)
        if flags & (_FLAG_ENCRYPTED | _FLAG_STRONG_ENCRYPTION | _FLAG_MASKED_HEADER):
            raise _reject("encrypted_entry", where)
        if method not in _ALLOWED_METHODS:
            raise _reject("unsupported_method", where, f"method {method}")
        name = _decode_name(name_raw, flags, extra)
        entries.append(_Central(name_raw, name, made_by, flags, method, crc, csize, usize, external, offset))
    if pos != eocd:
        raise _reject("central_directory_mismatch", detail="size or entry count disagrees")
    return entries, cd_offset


def _entry_kind(entry: _Central) -> str:
    """Return 'dir' or 'file', rejecting links, special files and ambiguity."""
    is_dir_name = entry.name.endswith("/")
    host = entry.made_by >> 8
    dos = entry.external & 0xFFFF
    if dos & _DOS_REPARSE_POINT:
        raise _reject("link", entry.name)
    mode = entry.external >> 16
    # Many writers (including Python's zipfile.writestr) store permission bits
    # without a file-type field. Type 0 means "unspecified": the trailing slash
    # decides, as in Info-ZIP unzip.
    if host == _HOST_UNIX and stat.S_IFMT(mode):
        if stat.S_ISLNK(mode):
            raise _reject("link", entry.name)
        if stat.S_ISDIR(mode):
            unix_dir = True
        elif stat.S_ISREG(mode):
            unix_dir = False
        else:
            raise _reject("special_file", entry.name)
        if unix_dir != is_dir_name:
            raise _reject("ambiguous_entry_type", entry.name)
    if (dos & _DOS_DIRECTORY) and not is_dir_name:
        raise _reject("ambiguous_entry_type", entry.name)
    return "dir" if is_dir_name else "file"


def _local_span(data: bytes, entry: _Central, cd_offset: int) -> tuple[int, int]:
    """Validate the local header; return (data_start, record_end)."""
    where = entry.name
    off = entry.offset
    if off + _LOCAL.size > cd_offset:
        raise _reject("local_header_mismatch", where)
    (sig, _needed, flags, method, _mtime, _mdate, crc, csize, usize, n_len, e_len) = _LOCAL.unpack_from(data, off)
    if sig != _SIG_LOCAL:
        raise _reject("local_header_mismatch", where, "bad signature")
    if flags != entry.flags or method != entry.method:
        raise _reject("local_header_mismatch", where, "flags or method")
    name_start = off + _LOCAL.size
    data_start = name_start + n_len + e_len
    if data_start > cd_offset:
        raise _reject("local_header_mismatch", where)
    if data[name_start : name_start + n_len] != entry.name_raw:
        raise _reject("local_header_mismatch", where, "name")
    local_extra = _parse_extra(data[name_start + n_len : data_start], where)
    if _decode_name(entry.name_raw, flags, local_extra) != entry.name:
        raise _reject("local_header_mismatch", where, "name")
    data_end = data_start + entry.csize
    if data_end > cd_offset:
        raise _reject("local_header_mismatch", where, "data exceeds archive")
    declared = (crc, csize, usize)
    expected = (entry.crc, entry.csize, entry.usize)
    if not flags & _FLAG_DESCRIPTOR:
        if declared != expected:
            raise _reject("local_header_mismatch", where, "crc or sizes")
        return data_start, data_end
    if declared != (0, 0, 0) and declared != expected:
        raise _reject("local_header_mismatch", where, "crc or sizes")
    # Data descriptor: 12 bytes, or 16 with its optional signature. Accept only
    # if exactly one form matches the central directory.
    fits = []
    for with_sig in (True, False):
        size = 16 if with_sig else 12
        if data_end + size > cd_offset:
            continue
        if with_sig:
            fields = struct.unpack_from("<IIII", data, data_end)
            ok = fields[0] == _SIG_DESCRIPTOR and fields[1:] == expected
        else:
            ok = struct.unpack_from("<III", data, data_end) == expected
        if ok:
            fits.append(data_end + size)
    if len(fits) != 1:
        raise _reject("local_header_mismatch", where, "data descriptor")
    return data_start, fits[0]


def _inflate(entry: _Central, payload: bytes) -> bytes:
    where = entry.name
    if entry.method == 0:
        if entry.csize != entry.usize:
            raise _reject("size_mismatch", where)
        out = payload
    else:
        d = zlib.decompressobj(-zlib.MAX_WBITS)
        try:
            # max_length bounds actual output (never flush(): it is unbounded).
            out = d.decompress(payload, entry.usize + 1)
        except zlib.error:
            raise _reject("corrupt_data", where) from None
        if not d.eof or d.unused_data or d.unconsumed_tail:
            raise _reject("corrupt_data", where, "stream does not end exactly")
    if len(out) != entry.usize:
        raise _reject("size_mismatch", where)
    if zlib.crc32(out) != entry.crc:
        raise _reject("crc_mismatch", where)
    return out


def _is_nested_archive(data: bytes) -> bool:
    return any(data[off : off + len(magic)] == magic for off, magic in _NESTED_MAGIC)


def intake_zip_bytes(
    data: bytes,
    limits: Limits | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> Snapshot:
    """Return an in-memory snapshot of a ZIP archive, or raise IntakeError."""
    limits = limits or Limits()
    deadline = clock() + limits.max_wall_ms / 1000
    if len(data) > limits.max_total_bytes:
        raise _reject("archive_too_large")
    entries, cd_offset = _read_central(data, limits)

    index = CollisionIndex()
    signals: list[Signal] = []
    kinds: list[str] = []
    file_count = 0
    declared_total = 0
    for entry in entries:
        kind = _entry_kind(entry)
        path = entry.name[:-1] if kind == "dir" else entry.name
        if path == "":
            raise PathRejected("empty_path", entry.name)
        check_relpath(path, limits)
        if not unicodedata.is_normalized("NFC", path):
            signals.append(Signal("non_nfc_name", path))
        index.add(path, is_dir=kind == "dir")
        if kind == "dir":
            if entry.usize != 0:
                raise _reject("ambiguous_entry_type", entry.name, "directory with content")
        else:
            file_count += 1
            if file_count > limits.max_files:
                raise _reject("too_many_files")
            if entry.usize > limits.max_file_bytes:
                raise _reject("file_too_large", path)
            declared_total += entry.usize
            if declared_total > limits.max_total_bytes:
                raise _reject("total_too_large")
            if entry.usize > max(entry.csize, 1) * limits.max_compression_ratio:
                raise _reject("compression_ratio", path)
            if entry.made_by >> 8 == _HOST_UNIX and (entry.external >> 16) & 0o111:
                signals.append(Signal("executable", path))
        kinds.append(kind)

    # Local records must tile [0, cd_offset) exactly.
    spans = sorted(
        (entry.offset, *_local_span(data, entry, cd_offset), i) for i, entry in enumerate(entries)
    )
    cursor = 0
    for start, _data_start, end, i in spans:
        if start < cursor:
            raise _reject("overlapping_entries", entries[i].name)
        if start > cursor:
            code = "leading_data" if cursor == 0 else "unexpected_data"
            raise _reject(code, entries[i].name)
        cursor = end
    if cursor != cd_offset:
        raise _reject("leading_data" if not spans else "unexpected_data")

    files: list[SnapshotFile] = []
    for start, data_start, _end, i in spans:
        if clock() > deadline:
            raise _reject("time_limit")
        entry = entries[i]
        payload = data[data_start : data_start + entry.csize]
        out = _inflate(entry, payload)
        if kinds[i] == "dir":
            continue
        if _is_nested_archive(out):
            signals.append(Signal("nested_archive", entry.name))
        files.append(SnapshotFile(entry.name, out, hashlib.sha256(out).hexdigest()))

    files.sort(key=lambda f: f.path)
    signals.sort(key=lambda s: (s.path, s.code))
    return Snapshot(
        kind="zip",
        files=tuple(files),
        signals=tuple(signals),
        archive_sha256=hashlib.sha256(data).hexdigest(),
    )


def intake_zip(
    archive: str | os.PathLike[str],
    limits: Limits | None = None,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> Snapshot:
    """Read a ZIP file (bounded, link-free) and return its in-memory snapshot."""
    limits = limits or Limits()
    archive = os.fspath(archive)
    try:
        st = _fs.lstat(archive)
    except FileNotFoundError:
        raise IntakeUsageError("archive_not_found") from None
    except OSError as exc:
        raise IntakeUsageError("archive_unreadable", detail=type(exc).__name__) from None
    if _fs.is_link_like(st) or not stat.S_ISREG(st.st_mode):
        raise IntakeUsageError("archive_not_regular_file")
    try:
        data = _fs.read_regular(archive, ".", st, limits.max_total_bytes, "archive_too_large")
    except IntakeError:
        raise
    except OSError as exc:
        raise IntakeError("io_error", detail=type(exc).__name__) from None
    return intake_zip_bytes(data, limits, clock=clock)
