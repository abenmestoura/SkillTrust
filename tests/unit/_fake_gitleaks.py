"""Fake Gitleaks for adapter tests (ST-011). Usage: python -I _fake_gitleaks.py MODE dir TARGET ...

MODE selects a behavior; "ok" imitates Gitleaks 8.30.1: report on stdout,
'scanned ~N bytes' on stderr, exit 99 when a file contains MARK.
"""

import json
import os
import sys
import time

MARK = b"FAKE_SECRET_MARK"


def main():
    mode, args = sys.argv[1], sys.argv[2:]
    if mode == "version":
        print(args[0] if args else "8.30.1")
        return 0
    target = args[1]
    total, findings = 0, []
    for name in sorted(os.listdir(target)):
        with open(os.path.join(target, name), "rb") as fh:
            data = fh.read()
        if mode == "skip_binary" and b"\x00" in data:
            continue  # like Gitleaks, which skips binary content types
        if mode == "skip_text" and b"\x00" not in data and name != "f00001":
            continue
        total += len(data)
        for number, line in enumerate(data.split(b"\n"), start=1):
            if MARK in line:
                findings.append({"RuleID": "generic-api-key", "StartLine": number, "EndLine": number, "Match": "REDACTED",
                                 "Secret": "REDACTED", "File": os.path.join(target, name).replace("\\", "/"),
                                 "Entropy": 4.5, "Fingerprint": "x"})
    if mode == "sleep":
        time.sleep(60)
    if mode == "context_match":
        for f in findings:
            f["Match"] = "KEY=REDACTED"
    if mode == "unredacted_match":
        for f in findings:
            f["Match"] = "KEY=real-secret-value"
    if mode == "unredacted":
        for f in findings:
            f["Secret"] = "real-secret-value"
    if mode == "unknown_file":
        for f in findings:
            f["File"] = "/elsewhere/f00001"
    if mode == "bad_rule":
        for f in findings:
            f["RuleID"] = "rule with spaces"
    if mode == "bad_span":
        for f in findings:
            f["StartLine"] = 999
            f["EndLine"] = 999
    if mode == "miscount":
        total += 1
    if mode != "no_count":
        sys.stderr.write(f"1:00AM INF scanned ~{total} bytes ({total} bytes) in 1ms\n")
    if mode == "malformed":
        sys.stdout.write("[{not json")
    elif mode == "huge":
        sys.stdout.write("[" + " " * (17 * 1024 * 1024) + "]")
    else:
        sys.stdout.write(json.dumps(findings))
    if mode == "error":
        return 1
    if mode == "wrong_exit":
        return 0
    return 99 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
