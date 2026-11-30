"""Bounded ZIP intake (ST-003; TT-001, TT-002, TT-003, TT-004, TT-005).

Archives are generated in memory, either with the standard library writer
(interoperability) or with tests/unit/_zipbuild.py (field-level adversarial
cases). Nothing is extracted or committed (ADR-017, ADR-021).
"""

import hashlib
import io
import os
import struct
import zipfile
import zlib

import pytest

from skilltrust.intake import (
    IntakeRejected,
    IntakeUsageError,
    Limits,
    intake_directory,
    intake_zip,
    intake_zip_bytes,
)

from _zipbuild import DIR_MODE, Entry, build, deflate, extra


def rejected(data, code, limits=None):
    with pytest.raises(IntakeRejected) as exc:
        intake_zip_bytes(data, limits)
    assert exc.value.code == code, str(exc.value)
    assert exc.value.target_induced is True
    return exc.value


def stdlib_zip(files, *, method=zipfile.ZIP_DEFLATED, streaming=False):
    buf = io.BytesIO()

    class NonSeekable(io.RawIOBase):
        def writable(self):
            return True

        def write(self, b):
            return buf.write(b)

    target = NonSeekable() if streaming else buf
    with zipfile.ZipFile(target, "w", compression=method) as zf:
        for name, data in files:
            zf.writestr(name, data)
    return buf.getvalue()


# --- interoperability with a standard writer --------------------------------

@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("streaming", [False, True], ids=["seekable", "data-descriptor"])
def test_stdlib_archive_is_accepted(method, streaming):
    files = [("b.md", b"bee"), ("a/z.txt", b"zed" * 50), ("caf\u00e9/r.md", b"\xef\xbb\xbfx\r\n"), ("e.txt", b"")]
    data = stdlib_zip(files, method=method, streaming=streaming)
    snap = intake_zip_bytes(data)
    assert snap.kind == "zip"
    assert snap.archive_sha256 == hashlib.sha256(data).hexdigest()
    assert [(f.path, f.data) for f in snap.files] == sorted(files)
    for f in snap.files:
        assert f.sha256 == hashlib.sha256(f.data).hexdigest()


def test_directory_entries_are_not_files():
    data = stdlib_zip([("d/", b""), ("d/x.txt", b"1"), ("empty/", b"")])
    assert [f.path for f in intake_zip_bytes(data).files] == ["d/x.txt"]


def test_same_content_as_directory_intake(tmp_path):
    files = {"SKILL_notes.md": b"# hi\r\n", "scripts/run.py": b"print(1)\n", "docs/caf\u00e9.md": b"\x00\xff"}
    for rel, content in files.items():
        p = tmp_path.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
    from_dir = intake_directory(tmp_path)
    from_zip = intake_zip_bytes(stdlib_zip(sorted(files.items(), reverse=True)))
    assert from_dir.files == from_zip.files


def test_deterministic():
    data = stdlib_zip([("a.txt", b"1"), ("b/c.txt", b"2")])
    assert intake_zip_bytes(data) == intake_zip_bytes(data)


def test_empty_archive():
    snap = intake_zip_bytes(build([]))
    assert snap.files == () and snap.file_count == 0


def test_comment_is_allowed():
    assert intake_zip_bytes(build([Entry("a.txt")], comment=b"commit 0123abcd")).file_count == 1


# --- archive framing (TT-003) -----------------------------------------------

def test_not_a_zip():
    rejected(b"hello world, definitely not an archive", "not_a_zip")
    rejected(b"", "not_a_zip")


def test_truncated_archive():
    data = build([Entry("a.txt", b"hello")])
    rejected(data[: len(data) // 2], "not_a_zip")


def test_trailing_data():
    rejected(build([Entry("a.txt")], after_eocd=b"JUNK"), "trailing_data")


def test_prepended_data_with_shifted_offsets():
    # A self-extractor style archive: offsets are consistent, but bytes precede
    # the first entry. Other tools may scan or install that prefix differently.
    rejected(build([Entry("a.txt")], prefix=b"#!/bin/sh\nexit 0\n"), "leading_data")


def test_prepended_data_without_shifted_offsets():
    rejected(build([Entry("a.txt")], prefix=b"MZ" + b"\x00" * 30, shift_offsets=False), "unexpected_data")


def test_eocd_signature_inside_comment():
    fake = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0)
    err = rejected(build([Entry("a.txt")], comment=b"x" + fake), "ambiguous_eocd")
    assert err.code == "ambiguous_eocd"


def test_data_between_central_directory_and_eocd():
    rejected(build([Entry("a.txt")], before_eocd=b"\x00" * 20, eocd={"cd_size": 0}), "unexpected_data")


def test_gap_between_entries():
    rejected(build([Entry("a.txt"), Entry("b.txt")], gap=b"hidden"), "unexpected_data")


def test_overlapping_entries():
    # Two central records pointing at the same local entry.
    entries = [Entry("a.txt"), Entry("b.txt")]
    data = build(entries, duplicate_cd=0)
    with pytest.raises(IntakeRejected) as exc:
        intake_zip_bytes(data)
    assert exc.value.code in {"duplicate_path", "overlapping_entries"}
    # "Quoted" overlap: b.txt's local record lies inside a.txt's data.
    inner = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 0, 0, 0x21, zlib.crc32(b"x"), 1, 1, 5, 0) + b"b.txtx"
    a = Entry("a.txt", inner)
    b = Entry("b.txt", b"x", cd={"offset": 30 + len("a.txt")})
    rejected(build([a, b]), "overlapping_entries")


def test_multi_disk():
    rejected(build([Entry("a.txt")], eocd={"disk": 1}), "multi_disk")
    rejected(build([Entry("a.txt", cd={"disk_start": 1})]), "multi_disk")


def test_entry_count_mismatch():
    rejected(build([Entry("a.txt"), Entry("b.txt")], eocd={"n_disk": 1, "n_total": 1}), "central_directory_mismatch")


@pytest.mark.parametrize(
    "eocd",
    [{"n_total": 0xFFFF, "n_disk": 0xFFFF}, {"cd_offset": 0xFFFFFFFF}, {"cd_size": 0xFFFFFFFF}],
)
def test_zip64_eocd_rejected(eocd):
    rejected(build([Entry("a.txt")], eocd=eocd), "zip64_unsupported")


def test_zip64_extra_field_rejected():
    z64 = extra(0x0001, struct.pack("<QQ", 1, 1))
    rejected(build([Entry("a.txt", extra_cd=z64)]), "zip64_unsupported")
    rejected(build([Entry("a.txt", extra_local=z64)]), "zip64_unsupported")


def test_zip64_sentinel_sizes_rejected():
    rejected(build([Entry("a.txt", cd={"csize": 0xFFFFFFFF})]), "zip64_unsupported")


def test_malformed_extra_field():
    rejected(build([Entry("a.txt", extra_cd=b"\x01\x02\xff")]), "bad_extra_field")
    rejected(build([Entry("a.txt", extra_cd=extra(0x5455, b"\x00") * 2)]), "bad_extra_field")


# --- local vs central consistency (TT-003) ----------------------------------

@pytest.mark.parametrize(
    "local",
    [{"name": b"b.txt"}, {"method": 8}, {"flags": 0x800}, {"crc": 1}, {"csize": 0}, {"usize": 99}],
    ids=["name", "method", "flags", "crc", "csize", "usize"],
)
def test_local_header_mismatch(local):
    rejected(build([Entry("a.txt", b"hello", local=local)]), "local_header_mismatch")


def test_descriptor_mismatch():
    data = build([Entry("a.txt", b"hello", descriptor="sig")])
    assert intake_zip_bytes(data).file_count == 1
    rejected(build([Entry("a.txt", b"hello", descriptor="sig", cd={"crc": 0})]), "local_header_mismatch")


def test_descriptor_without_signature():
    assert intake_zip_bytes(build([Entry("a.txt", b"hello", descriptor="nosig")])).file_count == 1


# --- entry content (TT-002, TT-003) -----------------------------------------

def test_encrypted_entry():
    rejected(build([Entry("a.txt", flags=0x1)]), "encrypted_entry")
    rejected(build([Entry("a.txt", flags=0x40)]), "encrypted_entry")


@pytest.mark.parametrize("method", [12, 14, 93, 99])
def test_unsupported_method(method):
    rejected(build([Entry("a.txt", method=method)]), "unsupported_method")


def test_crc_mismatch():
    rejected(build([Entry("a.txt", b"hello", cd={"crc": 1}, local={"crc": 1})]), "crc_mismatch")


def test_stored_size_mismatch():
    rejected(build([Entry("a.txt", b"hello", cd={"usize": 4}, local={"usize": 4})]), "size_mismatch")


def test_deflate_declared_size_too_small_is_bounded():
    data = b"A" * 1000
    e = Entry("a.txt", data, method=8, cd={"usize": 10}, local={"usize": 10})
    rejected(build([e]), "corrupt_data")


def test_deflate_declared_size_too_large():
    e = Entry("a.txt", b"hello", method=8, cd={"usize": 50}, local={"usize": 50})
    rejected(build([e]), "size_mismatch")


def test_deflate_with_trailing_bytes():
    payload = deflate(b"hello") + b"EXTRA"
    rejected(build([Entry("a.txt", b"hello", method=8, compressed=payload)]), "corrupt_data")


def test_corrupt_deflate_stream():
    rejected(build([Entry("a.txt", b"hello", method=8, compressed=b"\xff\xff\xff\xff\xff")]), "corrupt_data")


def test_compression_ratio_bomb():
    rejected(build([Entry("zeros.bin", b"\x00" * (1024 * 1024), method=8)]), "compression_ratio")


def test_compression_ratio_at_limit_is_accepted():
    data = b"\x00" * 1000
    e = Entry("z.bin", data, method=8)
    ratio = len(data) // len(deflate(data)) + 1
    assert intake_zip_bytes(build([e]), Limits(max_compression_ratio=ratio)).file_count == 1


def test_nested_archive_is_signalled_not_expanded():
    inner = stdlib_zip([("inner.txt", b"secret")])
    snap = intake_zip_bytes(build([Entry("pkg.zip", inner), Entry("a.gz", b"\x1f\x8b\x08rest")]))
    assert [f.path for f in snap.files] == ["a.gz", "pkg.zip"]
    assert [(s.code, s.path) for s in snap.signals] == [("nested_archive", "a.gz"), ("nested_archive", "pkg.zip")]


# --- entry types (TT-004) ---------------------------------------------------

def test_symlink_entry():
    rejected(build([Entry("link", b"/etc/passwd", external=0o120777 << 16)]), "link")


@pytest.mark.parametrize("mode", [0o010644, 0o020644, 0o060644, 0o140644])
def test_special_file_entry(mode):
    rejected(build([Entry("dev", external=mode << 16)]), "special_file")


def test_unix_mode_without_file_type_is_a_regular_file():
    # Regression (first CI run on Linux/macOS): zipfile.writestr on POSIX
    # stores 0o600 with no S_IFMT bits. Type 0 is "unspecified", not special.
    snap = intake_zip_bytes(build([Entry("a.txt", external=0o600 << 16), Entry("run.sh", external=0o755 << 16)]))
    assert [f.path for f in snap.files] == ["a.txt", "run.sh"]
    assert [(s.code, s.path) for s in snap.signals] == [("executable", "run.sh")]
    assert intake_zip_bytes(build([Entry("d/", b"", external=0o755 << 16)])).files == ()


def test_windows_reparse_point_entry():
    rejected(build([Entry("j", made_by=20, external=0x400)]), "link")


def test_directory_mode_without_slash():
    rejected(build([Entry("d", b"", external=DIR_MODE)]), "ambiguous_entry_type")
    rejected(build([Entry("d", b"", made_by=20, external=0x10)]), "ambiguous_entry_type")


def test_directory_with_content():
    rejected(build([Entry("d/", b"data")]), "ambiguous_entry_type")


# --- names (TT-001, TT-005) -------------------------------------------------

@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("../evil.txt", "dot_component"),
        ("a/../../evil.txt", "dot_component"),
        ("/etc/passwd", "absolute_path"),
        ("a\\..\\evil.txt", "backslash"),
        ("C:/evil.txt", "forbidden_char"),
        ("a.txt:ads", "forbidden_char"),
        ("CON.md", "reserved_name"),
        ("trailing. ", "trailing_dot_or_space"),
        ("evil\u202egpj.md", "bidi_char"),
        ("a\x00b", "control_char"),
        ("", "empty_path"),
        ("/", "empty_path"),
        ("a//b", "empty_component"),
    ],
)
def test_hostile_names(name, code):
    rejected(build([Entry(name)]), code)


def test_duplicate_names():
    rejected(build([Entry("a.txt", b"1"), Entry("a.txt", b"2")]), "duplicate_path")


def test_case_and_normalization_collisions():
    rejected(build([Entry("README.md"), Entry("readme.md")]), "path_collision")
    rejected(build([Entry("caf\u00e9.md"), Entry("cafe\u0301.md")]), "path_collision")
    rejected(build([Entry("Docs/a.md"), Entry("docs/b.md")]), "path_collision")


def test_file_directory_conflict():
    rejected(build([Entry("a"), Entry("a/b")]), "file_directory_conflict")


def test_non_ascii_name_without_utf8_flag():
    rejected(build([Entry("caf\u00e9.md".encode("cp437"), flags=0)]), "ambiguous_name_encoding")


def test_invalid_utf8_name_with_flag():
    rejected(build([Entry(b"bad\xff.md", flags=0x800)]), "bad_name_encoding")


def test_unicode_path_extra_field_must_agree():
    name = "a.md"
    good = extra(0x7075, b"\x01" + struct.pack("<I", zlib.crc32(name.encode())) + name.encode())
    bad = extra(0x7075, b"\x01" + struct.pack("<I", zlib.crc32(name.encode())) + b"evil.md")
    assert intake_zip_bytes(build([Entry(name, extra_cd=good)])).file_count == 1
    rejected(build([Entry(name, extra_cd=bad)]), "ambiguous_name_encoding")


# --- bounds (TT-002) --------------------------------------------------------

def test_archive_too_large():
    rejected(build([Entry("a.txt", b"x" * 200)]), "archive_too_large", Limits(max_total_bytes=100))


def test_file_too_large_is_checked_before_decompression():
    rejected(build([Entry("a.txt", b"12345")]), "file_too_large", Limits(max_file_bytes=4))


def test_total_too_large():
    # Declared sizes exceed the total while the compressed archive does not.
    entries = [Entry(f"f{i}.txt", b"x" * 400, method=8) for i in range(3)]
    rejected(build(entries), "total_too_large", Limits(max_total_bytes=1000, max_file_bytes=500))


def test_too_many_files_and_entries():
    entries = [Entry(f"f{i}.txt") for i in range(4)]
    rejected(build(entries), "too_many_files", Limits(max_files=3))
    dirs = [Entry(f"d{i}/", b"") for i in range(7)]
    rejected(build(dirs), "too_many_entries", Limits(max_files=3))


def test_path_limits():
    rejected(build([Entry("a/b/c/d.txt")]), "path_too_deep", Limits(max_depth=3))


def test_time_limit():
    ticks = iter(range(0, 10_000, 10))
    with pytest.raises(IntakeRejected) as exc:
        intake_zip_bytes(build([Entry("a"), Entry("b")]), Limits(max_wall_ms=15_000), clock=lambda: next(ticks))
    assert exc.value.code == "time_limit"


# --- file-based entry point -------------------------------------------------

def test_intake_zip_from_file(tmp_path):
    data = stdlib_zip([("a.txt", b"1")])
    path = tmp_path / "pkg.zip"
    path.write_bytes(data)
    assert intake_zip(path) == intake_zip_bytes(data)


def test_intake_zip_usage_errors(tmp_path):
    with pytest.raises(IntakeUsageError, match="archive_not_found"):
        intake_zip(tmp_path / "missing.zip")
    with pytest.raises(IntakeUsageError, match="archive_not_regular_file"):
        intake_zip(tmp_path)


def test_intake_zip_file_too_large(tmp_path):
    path = tmp_path / "big.zip"
    path.write_bytes(build([Entry("a.txt", b"x" * 200)]))
    with pytest.raises(IntakeRejected, match="archive_too_large"):
        intake_zip(path, Limits(max_total_bytes=100))


def test_intake_zip_symlink_rejected(tmp_path):
    real = tmp_path / "real.zip"
    real.write_bytes(build([Entry("a.txt")]))
    try:
        os.symlink(real, tmp_path / "link.zip")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks here: {type(exc).__name__}")
    with pytest.raises(IntakeUsageError, match="archive_not_regular_file"):
        intake_zip(tmp_path / "link.zip")


def test_error_messages_are_ascii():
    err = rejected(build([Entry("evil\u202egpj.md")]), "bidi_char")
    assert str(err).isascii()
