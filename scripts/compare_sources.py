"""Run the ST-011c source comparison (ADR-035). Usage:

    python scripts/compare_sources.py --gitleaks EXE --skill-scanner EXE
        [--public-zip anthropics-skills.zip] --out-json FILE --out-md FILE

Scans every synthetic package (scripts/comparison_corpus.py) and, if given,
every skill directory of a public skills repository ZIP, with native rules,
Gitleaks and Cisco skill-scanner, then writes agreement tables
(skilltrust.compare). Packages are written to private temporary directories
and only scanned, never executed. The public ZIP is read with zipfile, never
extracted as a whole: each member is checked (no absolute or parent paths,
regular files only, size-bounded) before being written.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))
sys.path.insert(0, str(HERE))

from comparison_corpus import PACKAGES  # noqa: E402
from skilltrust.adapters import load_gitleaks, load_skill_scanner  # noqa: E402
from skilltrust.compare import NATIVE, compare, fired, render_markdown  # noqa: E402
from skilltrust.report import scan  # noqa: E402
from skilltrust.stea import default_policy  # noqa: E402

SOURCES = [NATIVE, "gitleaks", "cisco-skill-scanner"]
MAX_MEMBER = 5 * 1024 * 1024


def write_tree(root: Path, files: dict[str, str | bytes]) -> None:
    for rel, data in files.items():
        path = root.joinpath(*rel.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def public_skills(zip_path: str) -> dict[str, dict[str, bytes]]:
    """skill name -> {relative path: bytes} for every <root>/skills/<name>/... member."""
    skills: dict[str, dict[str, bytes]] = {}
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            parts = info.filename.split("/")
            if len(parts) < 4 or parts[1] != "skills":
                continue
            rel = parts[3:]
            mode = info.external_attr >> 16
            if (info.filename.startswith("/") or "\\" in info.filename or any(p in ("", ".", "..") for p in rel)
                    or (mode and not stat.S_ISREG(mode)) or info.file_size > MAX_MEMBER):
                raise SystemExit(f"refusing archive member {info.filename!r}")
            skills.setdefault(parts[2], {})["/".join(rel)] = archive.read(info)
    return skills


def summarize(label: str, origin: str, intended: list[str] | None, report: dict) -> dict:
    units = fired(report)
    checks = {c["id"]: c["status"] for c in report["checks"]}
    return {
        "package": label,
        "origin": origin,
        "intended": intended,
        "verdict": [report["risk_verdict"], report["completeness"]],
        "adapter_checks": {k: v for k, v in sorted(checks.items()) if k.startswith("skilltrust.adapter.")},
        "fired": {s: sorted(units.get(s, set())) for s in SOURCES},
    }


def intended_hits(rows: list[dict]) -> dict:
    """Per source: how many author-intended (package, threat) pairs it fired on (author intent, not labels)."""
    pairs = [(r["package"], t) for r in rows if r["intended"] for t in r["intended"]]
    out = {"intended_pairs": len(pairs)}
    for s in SOURCES:
        out[s] = sum(1 for r in rows if r["intended"] for t in r["intended"] if t in r["fired"][s])
    out["union"] = sum(1 for r in rows if r["intended"] for t in r["intended"]
                       if any(t in r["fired"][s] for s in SOURCES))
    clean = [r for r in rows if r["intended"] == []]
    out["clean_packages"] = len(clean)
    for s in SOURCES:
        out[f"clean_fired_{s}"] = sum(1 for r in clean if r["fired"][s])
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--gitleaks", required=True)
    ap.add_argument("--skill-scanner", required=True)
    ap.add_argument("--public-zip")
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--out-md", required=True)
    args = ap.parse_args()
    policy = default_policy()
    adapters = [load_gitleaks(args.gitleaks, 120), load_skill_scanner(args.skill_scanner, 300)]
    jobs: list[tuple[str, str, list[str] | None, dict]] = [
        (f"synthetic/{name}", "synthetic", spec["intended"], spec["files"]) for name, spec in PACKAGES.items()]
    public_sha = None
    if args.public_zip:
        public_sha = hashlib.sha256(Path(args.public_zip).read_bytes()).hexdigest()
        jobs += [(f"public/{name}", "public", None, files) for name, files in sorted(public_skills(args.public_zip).items())]

    reports, rows = [], []
    for label, origin, intended, files in jobs:
        workdir = tempfile.mkdtemp(prefix="skilltrust-compare-")
        try:
            root = Path(workdir) / "pkg"
            write_tree(root, files)
            report = scan(root, policy, adapters=adapters, run_metadata=False).report
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        reports.append((label, report))
        rows.append(summarize(label, origin, intended, report))
        print(f"{label}: {report['risk_verdict']}/{report['completeness']}", file=sys.stderr)

    tables = {}
    for scope in ("synthetic", "public", "all"):
        subset = [(lbl, rep) for lbl, rep in reports if scope == "all" or lbl.startswith(scope + "/")]
        if not subset:
            continue
        tables[scope] = {
            "package_threat_any": compare(subset, SOURCES),
            "package_threat_medium": compare(subset, SOURCES, min_severity="medium"),
            "file_threat_any": compare(subset, SOURCES, by_file=True),
        }
    result = {
        "tools": {a.report_entry()["name"]: a.report_entry() for a in adapters},
        "policy": [policy.raw["policy_id"], policy.raw["policy_version"]],
        "public_zip_sha256": public_sha,
        "intended_hits_synthetic": intended_hits([r for r in rows if r["origin"] == "synthetic"]),
        "packages": rows,
        "tables": tables,
    }
    Path(args.out_json).write_text(json.dumps(result, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    md = []
    for scope, views in tables.items():
        for view, table in views.items():
            md += [f"### {scope}: {view}", "", render_markdown(table)]
    Path(args.out_md).write_text("\n".join(md), encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
