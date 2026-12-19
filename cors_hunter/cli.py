"""Command-line interface for cors-hunter."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import report
from .scanner import (InvalidTargetError, TargetUnreachableError,
                      fetch as default_fetch, scan_urls,
                      validate_target_url)


def load_targets(args: argparse.Namespace) -> List[str]:
    targets = list(args.targets or [])
    if args.file:
        with open(args.file, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)
    # De-duplicate, preserving order: scanning the same target twice
    # only doubles requests and duplicate findings.
    seen = set()
    unique = []
    for target in targets:
        if target not in seen:
            seen.add(target)
            unique.append(target)
    return unique


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cors-hunter",
        description="Scan URLs for CORS misconfigurations. "
                    "Authorised testing only — scan systems you own or "
                    "have explicit permission to test.",
    )
    parser.add_argument("targets", nargs="*", help="Target URL(s) to scan")
    parser.add_argument("-f", "--file",
                        help="File with one target URL per line")
    parser.add_argument("--format", choices=["terminal", "json", "markdown"],
                        default="terminal", help="Report format")
    parser.add_argument("-o", "--output", help="Write the report to a file")
    parser.add_argument("--timeout", type=float, default=10,
                        help="Per-request timeout in seconds (default: 10)")
    parser.add_argument("--fail-on", choices=["critical", "high", "medium",
                                              "low", "never"],
                        default="high",
                        help="Exit non-zero when a finding at or above this "
                             "severity exists (default: high)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be greater than 0")
    try:
        targets = load_targets(args)
    except OSError as exc:
        print(f"error: cannot read targets file: {exc}", file=sys.stderr)
        return 2
    if not targets:
        parser.error("no targets given (pass URLs or --file)")
    for target in targets:
        try:
            validate_target_url(target)
        except InvalidTargetError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    findings = []
    unreachable: List[str] = []
    try:
        # Default timeout keeps scanner.fetch (patchable in tests);
        # a custom timeout wraps it.
        fetch_fn = None
        if args.timeout != 10:
            fetch_fn = lambda url, headers, method: default_fetch(  # noqa: E731
                url, headers, method, timeout=args.timeout)
        findings = scan_urls(targets, fetch_fn=fetch_fn)
    except TargetUnreachableError as exc:
        # Partial results survive on the exception; the scan is
        # inconclusive for the dead target(s) — never "clean".
        findings = exc.findings
        unreachable = exc.urls

    if args.format == "json":
        output = report.to_json(findings, unreachable)
    elif args.format == "markdown":
        output = report.to_markdown(findings, unreachable)
    else:
        output = report.to_terminal(findings, unreachable)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(output + "\n")
        except OSError as exc:
            print(f"error: cannot write {args.output}: {exc}",
                  file=sys.stderr)
            return 2
    else:
        print(output)

    if unreachable:
        print("error: target(s) unreachable, scan inconclusive: "
              + ", ".join(unreachable), file=sys.stderr)
        return 2

    if args.fail_on == "never":
        return 0
    from .scanner import SEVERITY_ORDER
    threshold = SEVERITY_ORDER[args.fail_on]
    worst = max((SEVERITY_ORDER[f.severity] for f in findings), default=-1)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
