"""Deterministic manifest and digest (ST-004; ADR-011, ADR-012, ADR-023; TT-006)."""

import hashlib
import io
import json
import zipfile
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from skilltrust.intake import IntakeRejected, Snapshot, SnapshotFile, intake_directory, intake_zip_bytes
from skilltrust.manifest import build_manifest, manifest_sha256

from _zipbuild import UNIX, Entry, build

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = [json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "schemas").glob("*.schema.json")]
REGISTRY = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in SCHEMAS)
MANIFEST_SCHEMA = next(s for s in SCHEMAS if s["$id"].endswith("/manifest.schema.json"))


def validate(manifest):
    Draft202012Validator(MANIFEST_SCHEMA, registry=REGISTRY).validate(manifest)


def snap(*files):
    return Snapshot(
        kind="zip",
        files=tuple(SnapshotFile(p, d, hashlib.sha256(d).hexdigest()) for p, d in files),
        signals=(),
    )


def test_manifest_shape_and_exact_canonical_bytes():
    manifest = build_manifest(snap(("b.md", b"bee"), ("a.txt", b"")))
    validate(manifest)
    e_empty = hashlib.sha256(b"").hexdigest()
    e_bee = hashlib.sha256(b"bee").hexdigest()
    expected = (
        '{"digest_algorithm":"sha256-raw-bytes","entries":['
        f'{{"path":"a.txt","sha256":"{e_empty}","size_bytes":0}},'
        f'{{"path":"b.md","sha256":"{e_bee}","size_bytes":3}}'
        '],"manifest_schema":"0.2"}'
    ).encode("utf-8")
    assert manifest_sha256(manifest) == hashlib.sha256(expected).hexdigest()


def test_golden_digest_is_stable():
    """Pinned value: any change to canonicalization or manifest layout must be
    deliberate (bump manifest_schema). Identical on every OS in CI."""
    manifest = build_manifest(snap(("SKILL_notes.md", b"# x\r\n"), ("scripts/run.sh", b"echo hi\n")))
    assert manifest_sha256(manifest) == GOLDEN


GOLDEN = "72ee0c690afc5b9ba21e26ea8f6300262d36c68f36ab5002c92aca555773c0bd"


def test_entries_sorted_by_utf8_bytes():
    manifest = build_manifest(snap(("z", b""), ("é", b""), ("b", b""), ("a/x", b""), ("C", b"")))
    assert [e["path"] for e in manifest["entries"]] == ["C", "a/x", "b", "z", "é"]


def test_independent_of_snapshot_order():
    a = snap(("a", b"1"), ("b", b"2"))
    b = snap(("b", b"2"), ("a", b"1"))
    assert manifest_sha256(build_manifest(a)) == manifest_sha256(build_manifest(b))


def test_raw_bytes_line_endings_change_the_digest():
    lf = manifest_sha256(build_manifest(snap(("a.md", b"x\n"))))
    crlf = manifest_sha256(build_manifest(snap(("a.md", b"x\r\n"))))
    assert lf != crlf


def test_paths_are_nfc_normalized():
    nfd = intake_zip_bytes(build([Entry("café.md", b"1")]))
    nfc = intake_zip_bytes(build([Entry("café.md", b"1")]))
    assert [(s.code, s.path) for s in nfd.signals] == [("non_nfc_name", "café.md")]
    assert nfc.signals == ()
    m = build_manifest(nfd)
    assert m["entries"][0]["path"] == "café.md"
    assert manifest_sha256(m) == manifest_sha256(build_manifest(nfc))


def test_executable_bit_is_a_signal_not_part_of_the_digest():
    exe = intake_zip_bytes(build([Entry("run.sh", b"echo", made_by=UNIX, external=0o100755 << 16)]))
    plain = intake_zip_bytes(build([Entry("run.sh", b"echo", made_by=UNIX, external=0o100644 << 16)]))
    dos = intake_zip_bytes(build([Entry("run.sh", b"echo", made_by=20, external=0)]))
    assert [(s.code, s.path) for s in exe.signals] == [("executable", "run.sh")]
    assert plain.signals == () and dos.signals == ()
    digests = {manifest_sha256(build_manifest(s)) for s in (exe, plain, dos)}
    assert len(digests) == 1


def test_same_digest_for_directory_and_zip_intake(tmp_path):
    files = {"notes.md": b"# t\r\n", "scripts/a.py": b"print(1)\n", "d/café.txt": b"\x00\xff", "e": b""}
    for rel, data in files.items():
        p = tmp_path.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for rel, data in reversed(list(files.items())):
            zf.writestr(rel, data)
    from_dir = build_manifest(intake_directory(tmp_path))
    from_zip = build_manifest(intake_zip_bytes(buf.getvalue()))
    validate(from_dir)
    assert from_dir == from_zip
    assert manifest_sha256(from_dir) == manifest_sha256(from_zip)


def test_zip_entry_order_does_not_matter():
    a = intake_zip_bytes(build([Entry("a", b"1"), Entry("b/c", b"2")]))
    b = intake_zip_bytes(build([Entry("b/c", b"2"), Entry("a", b"1")]))
    assert a.archive_sha256 != b.archive_sha256
    assert manifest_sha256(build_manifest(a)) == manifest_sha256(build_manifest(b))


def test_empty_package_is_rejected():
    with pytest.raises(IntakeRejected) as exc:
        build_manifest(snap())
    assert exc.value.code == "empty_package"
    assert exc.value.target_induced is True


def test_tampered_snapshot_is_detected():
    bad = Snapshot(kind="zip", files=(SnapshotFile("a", b"data", "0" * 64),), signals=())
    with pytest.raises(ValueError):
        build_manifest(bad)


def test_colliding_snapshot_is_rejected():
    # Intake prevents this; the manifest re-checks defensively.
    with pytest.raises(IntakeRejected, match="path_collision"):
        build_manifest(snap(("café", b"1"), ("café", b"2")))
