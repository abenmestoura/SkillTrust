"""Minimal ZIP writer for adversarial tests (ST-003).

Builds archives byte by byte so every header field can be set independently.
Archives exist only in memory during tests; none are committed (ADR-017).
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

UNIX = 3 << 8 | 20
FILE_MODE = 0o100644 << 16
DIR_MODE = (0o040755 << 16) | 0x10


@dataclass
class Entry:
    name: str | bytes
    data: bytes = b"x"
    method: int = 0
    flags: int | None = None  # default: UTF-8 flag iff name is non-ASCII
    made_by: int = UNIX
    external: int | None = None  # default: FILE_MODE or DIR_MODE
    extra_local: bytes = b""
    extra_cd: bytes = b""
    descriptor: str | None = None  # None, "sig" or "nosig"
    zero_local_fields: bool = True  # with a descriptor, local crc/sizes are 0
    compressed: bytes | None = None  # override compressed payload
    local: dict = field(default_factory=dict)  # overrides: name, flags, method, crc, csize, usize
    cd: dict = field(default_factory=dict)  # overrides: crc, csize, usize, offset, disk_start


def deflate(data: bytes, level: int = 9) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -zlib.MAX_WBITS)
    return c.compress(data) + c.flush()


def build(
    entries: list[Entry],
    *,
    comment: bytes = b"",
    prefix: bytes = b"",
    shift_offsets: bool = True,
    gap: bytes = b"",
    before_eocd: bytes = b"",
    after_eocd: bytes = b"",
    duplicate_cd: int | None = None,
    eocd: dict | None = None,
) -> bytes:
    body = bytearray()
    records = []
    for i, e in enumerate(entries):
        name = e.name.encode("utf-8") if isinstance(e.name, str) else e.name
        flags = e.flags if e.flags is not None else (0x800 if not name.isascii() else 0)
        if e.descriptor:
            flags |= 0x8
        payload = e.compressed if e.compressed is not None else (deflate(e.data) if e.method == 8 else e.data)
        crc = zlib.crc32(e.data)
        is_dir = name.endswith(b"/")
        external = e.external if e.external is not None else (DIR_MODE if is_dir else FILE_MODE)
        offset = len(body) + (len(prefix) if shift_offsets else 0)
        lf = {"name": name, "flags": flags, "method": e.method, "crc": crc, "csize": len(payload), "usize": len(e.data)}
        if e.descriptor and e.zero_local_fields:
            lf.update(crc=0, csize=0, usize=0)
        lf.update(e.local)
        body += struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, lf["flags"], lf["method"], 0, 0x21,
                            lf["crc"], lf["csize"], lf["usize"], len(lf["name"]), len(e.extra_local))
        body += lf["name"] + e.extra_local + payload
        if e.descriptor == "sig":
            body += struct.pack("<IIII", 0x08074B50, crc, len(payload), len(e.data))
        elif e.descriptor == "nosig":
            body += struct.pack("<III", crc, len(payload), len(e.data))
        if i == 0 and gap:
            body += gap
        cf = {"crc": crc, "csize": len(payload), "usize": len(e.data), "offset": offset, "disk_start": 0,
              "flags": flags, "method": e.method}
        cf.update(e.cd)
        records.append(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, e.made_by, 20, cf["flags"], cf["method"], 0, 0x21,
                                   cf["crc"], cf["csize"], cf["usize"], len(name), len(e.extra_cd), 0,
                                   cf["disk_start"], 0, external, cf["offset"]) + name + e.extra_cd)
    if duplicate_cd is not None:
        records.append(records[duplicate_cd])
    cd = b"".join(records)
    cd_offset = len(body) + (len(prefix) if shift_offsets else 0)
    ef = {"disk": 0, "cd_disk": 0, "n_disk": len(records), "n_total": len(records),
          "cd_size": len(cd), "cd_offset": cd_offset}
    ef.update(eocd or {})
    end = struct.pack("<IHHHHIIH", 0x06054B50, ef["disk"], ef["cd_disk"], ef["n_disk"], ef["n_total"],
                      ef["cd_size"], ef["cd_offset"], len(comment)) + comment
    return prefix + bytes(body) + cd + before_eocd + end + after_eocd


def extra(header_id: int, payload: bytes) -> bytes:
    return struct.pack("<HH", header_id, len(payload)) + payload
