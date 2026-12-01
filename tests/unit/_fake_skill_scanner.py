"""Fake Cisco skill-scanner for adapter tests (ST-011b). Usage: python -I _fake_skill_scanner.py MODE scan DIR ...

MODE selects a behavior; "ok" imitates skill-scanner 2.3.2: one JSON result on
stdout, exit 0, one finding per file line containing MARK (reported twice, the
second time with a lower-case, backslash path, as the real tool sometimes
does). The snippet carries the line text, which must never reach the report.
"""

import json
import os
import sys
import time

MARK = "FAKE_CISCO_MARK"


def main():
    mode, args = sys.argv[1], sys.argv[2:]
    target = args[1]
    findings = []
    for dirpath, _dirs, files in os.walk(target):
        for name in sorted(files):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, target).replace(os.sep, "/")
            with open(full, "rb") as fh:
                text = fh.read().decode("utf-8", "replace")
            for number, line in enumerate(text.split("\n"), start=1):
                if MARK in line:
                    for path in (rel, rel.lower().replace("/", "\\")):
                        findings.append({"id": "x", "rule_id": "DATA_EXFIL_HTTP_POST", "category": "data_exfiltration",
                                         "severity": "CRITICAL", "title": line, "description": line,
                                         "file_path": path, "line_number": number, "snippet": line,
                                         "remediation": None, "analyzer": "static", "metadata": {"m": line}})
    doc = {"skill_name": "x", "skill_path": target, "is_safe": not findings, "max_severity": "SAFE",
           "findings_count": len(findings), "findings": findings, "scan_duration_seconds": 0.1, "duration_ms": 100,
           "analyzers_used": ["static_analyzer", "bytecode", "pipeline", "correlation"],
           "timestamp": "2026-12-01T00:00:00+00:00", "scan_metadata": {}}
    if mode == "sleep":
        time.sleep(60)
    if mode == "package_level":
        for f in findings:
            f["file_path"] = None
    if mode == "unknown_file":
        for f in findings:
            f["file_path"] = "elsewhere/x.py"
    if mode == "unknown_category":
        for f in findings:
            f["category"] = "new_category"
    if mode == "bad_severity":
        for f in findings:
            f["severity"] = "SAFE"
    if mode == "bad_rule":
        for f in findings:
            f["rule_id"] = "rule with spaces"
    if mode == "miscount":
        doc["findings_count"] += 1
    if mode == "wrong_target":
        doc["skill_path"] = os.path.dirname(target)
    if mode == "analyzer_missing":
        doc["analyzers_used"] = ["static_analyzer"]
    if mode == "analyzer_failed":
        doc["analyzers_failed"] = [{"analyzer": "bytecode", "error": "boom"}]
    sys.stderr.write("Scanning...\n")
    if mode == "malformed":
        sys.stdout.write("{not json")
    elif mode == "list":
        sys.stdout.write("[]")
    elif mode == "huge":
        sys.stdout.write("{" + " " * (17 * 1024 * 1024) + "}")
    else:
        sys.stdout.write(json.dumps(doc))
    return 1 if mode == "error" else 0


if __name__ == "__main__":
    sys.exit(main())
