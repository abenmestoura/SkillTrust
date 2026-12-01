"""Command-line interface (ST-010; ADR-016 exit codes; ADR-032 argparse).

    skilltrust scan PATH [--policy FILE] [--output FILE] [--text-excerpts] [--no-run-metadata]
                         [--gitleaks EXE] [--skill-scanner EXE]

The JSON report goes to stdout (or --output) as canonical JSON (JCS) plus a
newline; a one-line summary goes to stderr. Only tool-authored values are
printed outside the report, never target text (TT-008).

Exit codes (ADR-016): 0 clean, 1 internal error, 2 usage error, 4 review
required, 8 blocked, +16 incomplete.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, NoReturn, Sequence, TextIO

from . import __version__
from .canonical import canonicalize
from .adapters import ToolUnusable, load_gitleaks, load_skill_scanner
from .checks import PolicyError
from .intake import IntakeUsageError
from .report import scan
from .stea import default_policy, load_policy

EXIT_INTERNAL = 1
EXIT_USAGE = 2
MAX_POLICY_BYTES = 1024 * 1024


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: usage error: {message}\n")


def _parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="skilltrust", description="Local, static evidence scan of an Agent Skill package.")
    parser.add_argument("--version", action="version", version=f"skilltrust {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)
    scan_cmd = commands.add_parser("scan", help="Scan a skill directory or ZIP file and print a JSON report.")
    scan_cmd.add_argument("path", help="Skill directory or ZIP file (read only, never executed).")
    scan_cmd.add_argument("--policy", metavar="FILE", help="Policy JSON file (default: built-in skilltrust.default).")
    scan_cmd.add_argument("--output", "-o", metavar="FILE", help="Write the report to FILE instead of stdout.")
    scan_cmd.add_argument("--text-excerpts", action="store_true",
                          help="Include redacted text excerpts in evidence (off by default; ADR-030).")
    scan_cmd.add_argument("--no-run-metadata", action="store_true",
                          help="Omit the non-reproducible 'run' object, so the output is byte-identical across runs.")
    scan_cmd.add_argument("--gitleaks", metavar="EXE",
                          help="Path to a Gitleaks 8.x executable to run as an adapter (ADR-033). Never looked up on PATH.")
    scan_cmd.add_argument("--skill-scanner", metavar="EXE",
                          help="Path to a Cisco skill-scanner 2.x executable to run as an adapter (ADR-034). "
                               "Never looked up on PATH.")
    return parser


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise PolicyError("policy_duplicate_key")
        out[key] = value
    return out


def _reject_float(_text: str) -> NoReturn:
    raise PolicyError("policy_float")


def read_policy(path: str) -> Any:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_POLICY_BYTES + 1)
    except OSError as exc:
        raise PolicyError("policy_unreadable", type(exc).__name__) from None
    if len(data) > MAX_POLICY_BYTES:
        raise PolicyError("policy_too_large")
    try:
        return load_policy(json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicates,
                                      parse_float=_reject_float, parse_constant=_reject_float))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise PolicyError("policy_not_json") from None


def _summary(result) -> str:
    a = result.assessment
    return (f"skilltrust: {a.risk_verdict} / {a.completeness}; findings={len(a.findings)}; "
            f"exit={a.exit_code}; report_sha256={result.report_sha256}")


def main(argv: Sequence[str] | None = None, *, stdout: TextIO | None = None, stderr: TextIO | None = None) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    args = _parser().parse_args(argv)
    try:
        policy = read_policy(args.policy) if args.policy else default_policy()
        timeout_s = policy.limits["max_wall_ms"] / 1000
        adapters = [load_gitleaks(args.gitleaks, timeout_s)] if args.gitleaks else []
        if args.skill_scanner:
            adapters.append(load_skill_scanner(args.skill_scanner, timeout_s))
        result = scan(args.path, policy, text_excerpts=args.text_excerpts, run_metadata=not args.no_run_metadata,
                      adapters=adapters)
        payload = canonicalize(result.report).decode("utf-8") + "\n"
        if args.output:
            with open(args.output, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload)
        else:
            stdout.write(payload)
            stdout.flush()
    except (PolicyError, IntakeUsageError, ToolUnusable) as exc:
        stderr.write(f"skilltrust: usage error: {type(exc).__name__}: {exc.code}\n")
        return EXIT_USAGE
    except OSError as exc:
        stderr.write(f"skilltrust: cannot write report: {type(exc).__name__}\n")
        return EXIT_INTERNAL
    except Exception as exc:  # fail closed: no verdict on an internal error
        stderr.write(f"skilltrust: internal error: {type(exc).__name__}\n")
        return EXIT_INTERNAL
    stderr.write(_summary(result) + "\n")
    return result.exit_code


def run() -> NoReturn:
    sys.exit(main())
