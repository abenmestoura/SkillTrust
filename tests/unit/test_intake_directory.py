"""Bounded local directory intake (ST-002; TT-001, TT-002, TT-004, TT-005, TT-006).

Test trees are generated at runtime in pytest's tmp_path; no fixture files are
committed (ADR-017). Platform-specific cases are skipped with a reason.
"""

import hashlib
import os
import sys

import pytest

from skilltrust.intake import (
    IntakeError,
    IntakeRejected,
    IntakeUsageError,
    Limits,
    intake_directory,
)
from skilltrust.intake import directory as directory_mod


def write(root, rel, data=b"x"):
    path = root.joinpath(*rel.split("/"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def rejected(root, code, limits=None):
    with pytest.raises(IntakeRejected) as exc:
        intake_directory(root, limits)
    assert exc.value.code == code
    assert exc.value.target_induced is True
    return exc.value


# --- nominal behaviour -------------------------------------------------------

def test_snapshot_contents_order_and_digests(tmp_path):
    write(tmp_path, "b.md", b"bee")
    write(tmp_path, "a/z.txt", b"zed")
    write(tmp_path, "a/b/c.py", b"print()")
    write(tmp_path, "A_upper.md", b"")
    (tmp_path / "empty_dir").mkdir()

    snap = intake_directory(tmp_path)

    assert snap.kind == "directory"
    assert [f.path for f in snap.files] == ["A_upper.md", "a/b/c.py", "a/z.txt", "b.md"]
    for f in snap.files:
        assert f.sha256 == hashlib.sha256(f.data).hexdigest()
    assert snap.file_count == 4
    assert snap.total_bytes == 3 + 3 + 7 + 0
    assert snap.signals == ()
    assert snap.archive_sha256 is None


def test_raw_bytes_preserved(tmp_path):
    payload = b"\xef\xbb\xbfline1\r\nline2\rline3\n\x00\xff"
    write(tmp_path, "raw.bin", payload)
    (f,) = intake_directory(tmp_path).files
    assert f.data == payload
    assert f.sha256 == hashlib.sha256(payload).hexdigest()


def test_deterministic_across_runs(tmp_path):
    for i in range(30):
        write(tmp_path, f"d{i % 4}/f{i}.txt", str(i).encode())
    assert intake_directory(tmp_path) == intake_directory(tmp_path)


def test_unicode_names_are_kept_as_is(tmp_path):
    write(tmp_path, "café.md", b"1")
    (f,) = intake_directory(tmp_path).files
    assert f.path == "café.md"


def test_intake_never_opens_for_writing(tmp_path, monkeypatch):
    """ADR-021: nothing is written to disk during intake."""
    write(tmp_path, "a/b.txt", b"data")
    write(tmp_path, "c.txt", b"data")
    before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    seen = []
    real_open = directory_mod._open

    def guarded_open(path, flags, *args, **kwargs):
        seen.append(flags)
        assert not flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(directory_mod, "_open", guarded_open)
    intake_directory(tmp_path)
    assert len(seen) == 2
    after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    assert before == after


# --- root handling (usage errors) -------------------------------------------

def test_missing_root(tmp_path):
    with pytest.raises(IntakeUsageError) as exc:
        intake_directory(tmp_path / "nope")
    assert exc.value.code == "root_not_found"
    assert exc.value.target_induced is False


def test_root_is_a_file(tmp_path):
    with pytest.raises(IntakeUsageError, match="root_not_directory"):
        intake_directory(write(tmp_path, "f.txt"))


def _symlink_or_skip(target, link, is_dir=False):
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create symlinks here: {type(exc).__name__}")


def test_root_symlink_is_rejected(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    _symlink_or_skip(real, tmp_path / "link", is_dir=True)
    with pytest.raises(IntakeUsageError, match="root_not_directory"):
        intake_directory(tmp_path / "link")


# --- links and special files (TT-004) ---------------------------------------

def test_file_symlink_is_rejected(tmp_path):
    outside = write(tmp_path, "outside/secret.txt", b"secret")
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    _symlink_or_skip(outside, pkg / "link.txt")
    rejected(pkg, "link")


def test_dangling_symlink_is_rejected(tmp_path):
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    _symlink_or_skip(tmp_path / "missing", pkg / "dangling")
    rejected(pkg, "link")


def test_directory_symlink_is_rejected(tmp_path):
    outside = tmp_path / "outside"
    write(outside, "x.txt")
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    _symlink_or_skip(outside, pkg / "linkdir", is_dir=True)
    rejected(pkg, "link")


@pytest.mark.skipif(sys.platform != "win32", reason="NTFS junctions are Windows-only")
def test_junction_is_rejected(tmp_path):
    import _winapi

    outside = tmp_path / "outside"
    write(outside, "x.txt")
    pkg = tmp_path / "pkg"
    pkg.mkdir()
    _winapi.CreateJunction(str(outside), str(pkg / "junction"))
    rejected(pkg, "link")


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFOs require POSIX")
def test_fifo_is_rejected_without_blocking(tmp_path):
    os.mkfifo(tmp_path / "pipe")
    rejected(tmp_path, "special_file")


def test_hardlink_is_read_once_and_signalled(tmp_path):
    pkg = tmp_path / "pkg"
    original = write(pkg, "a.txt", b"same")
    try:
        os.link(original, pkg / "b.txt")
    except OSError as exc:
        pytest.skip(f"cannot create hardlinks here: {type(exc).__name__}")
    snap = intake_directory(pkg)
    assert [f.path for f in snap.files] == ["a.txt", "b.txt"]
    assert [(s.code, s.path) for s in snap.signals] == [("hardlink", "a.txt"), ("hardlink", "b.txt")]


def test_file_swapped_after_listing_is_detected(tmp_path, monkeypatch):
    write(tmp_path, "a.txt", b"data")
    real_fstat = directory_mod._fstat

    def swapped_fstat(fd):
        st = real_fstat(fd)
        fake = list(st)
        fake[1] = st.st_ino + 1  # st_ino
        return os.stat_result(fake)

    monkeypatch.setattr(directory_mod, "_fstat", swapped_fstat)
    rejected(tmp_path, "changed_during_intake")


# --- names and collisions (TT-005) ------------------------------------------

def test_bidi_name_is_rejected(tmp_path):
    write(tmp_path, "evil‮gpj.md")
    err = rejected(tmp_path, "bidi_char")
    assert str(err).isascii()


@pytest.mark.skipif(sys.platform == "win32", reason="Windows cannot create these names")
@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("trailing.", "trailing_dot_or_space"),
        ("trailing ", "trailing_dot_or_space"),
        ("q?.md", "forbidden_char"),
        ("back\\slash", "backslash"),
        ("CON.txt", "reserved_name"),
        ("line\nbreak", "control_char"),
    ],
)
def test_windows_hostile_names_rejected_on_posix(tmp_path, name, code):
    (tmp_path / name).write_bytes(b"x")
    rejected(tmp_path, code)


@pytest.mark.skipif(sys.platform == "win32", reason="undecodable names need a POSIX byte-path filesystem")
def test_undecodable_name_is_rejected(tmp_path):
    try:
        fd = os.open(os.fsencode(tmp_path) + b"/bad\xff", os.O_WRONLY | os.O_CREAT)
    except OSError as exc:
        pytest.skip(f"filesystem refuses non-UTF-8 names: {type(exc).__name__}")
    os.close(fd)
    rejected(tmp_path, "not_utf8")


def test_case_collision_is_rejected(tmp_path):
    write(tmp_path, "README.md", b"1")
    write(tmp_path, "readme.md", b"2")
    if len(list(tmp_path.iterdir())) != 2:
        pytest.skip("case-insensitive filesystem")
    rejected(tmp_path, "path_collision")


def test_unicode_normalization_collision_is_rejected(tmp_path):
    write(tmp_path, "café.md", b"1")
    write(tmp_path, "café.md", b"2")
    if len(list(tmp_path.iterdir())) != 2:
        pytest.skip("normalization-insensitive filesystem")
    rejected(tmp_path, "path_collision")


# --- bounds (TT-002) --------------------------------------------------------

def test_file_too_large(tmp_path):
    write(tmp_path, "ok.txt", b"1234")
    write(tmp_path, "big.txt", b"12345")
    rejected(tmp_path, "file_too_large", Limits(max_file_bytes=4))


def test_file_at_limit_is_accepted(tmp_path):
    write(tmp_path, "ok.txt", b"1234")
    assert intake_directory(tmp_path, Limits(max_file_bytes=4)).total_bytes == 4


def test_total_too_large(tmp_path):
    for i in range(3):
        write(tmp_path, f"f{i}.txt", b"1234")
    rejected(tmp_path, "total_too_large", Limits(max_total_bytes=10))


def test_too_many_files(tmp_path):
    for i in range(4):
        write(tmp_path, f"f{i}.txt")
    rejected(tmp_path, "too_many_files", Limits(max_files=3))
    assert intake_directory(tmp_path, Limits(max_files=4)).file_count == 4


def test_too_many_entries_from_empty_directories(tmp_path):
    for i in range(7):
        (tmp_path / f"d{i}").mkdir()
    rejected(tmp_path, "too_many_entries", Limits(max_files=3))


def test_too_deep(tmp_path):
    write(tmp_path, "a/b/c/d.txt")
    rejected(tmp_path, "path_too_deep", Limits(max_depth=3))


def test_path_too_long(tmp_path):
    write(tmp_path, "abcdefgh/ij.txt")
    rejected(tmp_path, "path_too_long", Limits(max_path_bytes=10))


def test_time_limit(tmp_path):
    for i in range(3):
        write(tmp_path, f"f{i}.txt")
    ticks = iter(range(0, 10_000, 10))  # each clock call advances 10 s

    with pytest.raises(IntakeRejected) as exc:
        intake_directory(tmp_path, Limits(max_wall_ms=15_000), clock=lambda: next(ticks))
    assert exc.value.code == "time_limit"


def test_limits_validation():
    with pytest.raises(ValueError):
        Limits(max_files=0)
    with pytest.raises(ValueError):
        Limits(max_files=True)
    with pytest.raises(ValueError):
        Limits(max_path_bytes=2048)
    policy = {"max_files": 1, "max_file_bytes": 2, "max_total_bytes": 3, "max_compression_ratio": 4,
              "max_path_bytes": 5, "max_depth": 6, "max_wall_ms": 7}
    assert Limits.from_policy(policy) == Limits(1, 2, 3, 4, 5, 6, 7)
    with pytest.raises(ValueError):
        Limits.from_policy({**policy, "extra": 1})


def test_io_error_is_not_attributed_to_target(tmp_path, monkeypatch):
    write(tmp_path, "a.txt")

    def failing_open(*args, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(directory_mod, "_open", failing_open)
    with pytest.raises(IntakeError) as exc:
        intake_directory(tmp_path)
    assert exc.value.code == "io_error"
    assert exc.value.target_induced is False
