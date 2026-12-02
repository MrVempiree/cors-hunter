"""Report rendering for cors-hunter: terminal, JSON and Markdown.

Every renderer accepts an optional ``unreachable`` list: targets that
never answered. Those targets are inconclusive — they must never be
reported as clean, so the renderers say so explicitly in each format.
"""

from __future__ import annotations

import json
from typing import List, Optional

from .scanner import Finding

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def to_json(findings: List[Finding],
            unreachable: Optional[List[str]] = None) -> str:
    payload = {
        "tool": "cors-hunter",
        "findings_count": len(findings),
        "findings": [f.to_dict() for f in findings],
        "unreachable_targets": list(unreachable or []),
        "inconclusive": bool(unreachable),
    }
    return json.dumps(payload, indent=2)


def to_markdown(findings: List[Finding],
                unreachable: Optional[List[str]] = None) -> str:
    lines = ["# cors-hunter report", ""]
    if unreachable:
        lines.append("## Unreachable targets (scan inconclusive)")
        lines.append("")
        for url in unreachable:
            lines.append(f"- {url} — no verdict: the target never answered.")
        lines.append("")
    if not findings:
        if unreachable:
            lines.append("No CORS misconfigurations found on reachable "
                         "targets.")
        else:
            lines.append("No CORS misconfigurations found.")
        return "\n".join(lines) + "\n"
    lines.append(f"**{len(findings)} finding(s)**")
    lines.append("")
    for f in findings:
        lines.append(f"## [{SEVERITY_LABEL[f.severity]}] {f.title}")
        lines.append("")
        lines.append(f"- **URL:** {f.url}")
        lines.append(f"- **Check:** {f.check}")
        lines.append(f"- **Detail:** {f.detail}")
        evidence = ", ".join(f"{k}={v}" for k, v in f.evidence.items())
        lines.append(f"- **Evidence:** {evidence}")
        lines.append(f"- **Remediation:** {f.remediation}")
        lines.append("")
    return "\n".join(lines)


def to_terminal(findings: List[Finding],
                unreachable: Optional[List[str]] = None) -> str:
    unreachable = list(unreachable or [])
    if not findings and unreachable:
        # Never print the "clean" line for a scan that never reached
        # its target(s).
        lines = ["[!] Scan inconclusive — target(s) unreachable, no verdict:"]
        lines += [f"    {url}" for url in unreachable]
        return "\n".join(lines)
    if not findings:
        return "[+] No CORS misconfigurations found."
    out = []
    for f in findings:
        out.append(f"[{SEVERITY_LABEL[f.severity]}] {f.title}")
        out.append(f"    URL:    {f.url}")
        out.append(f"    Detail: {f.detail}")
        for key, value in f.evidence.items():
            out.append(f"    {key}: {value}")
        out.append(f"    Fix:    {f.remediation}")
        out.append("")
    out.append(f"{len(findings)} finding(s) total.")
    if unreachable:
        out.append("[!] Scan inconclusive for unreachable target(s):")
        out += [f"    {url}" for url in unreachable]
    return "\n".join(out)
