#!/usr/bin/env python3
"""Classify GitHub issues, detect missing bug reproduction steps, and flag security reports."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

SECURITY_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\bcve-\d{4}-\d{4,7}\b", re.IGNORECASE),
    re.compile(r"\b(xss|csrf|ssrf|sqli|rce|xxe)\b", re.IGNORECASE),
    re.compile(r"\b(sql|command|code|template)\s+injection\b", re.IGNORECASE),
    re.compile(r"\b(auth(?:entication|orization)?\s+bypass|privilege\s+escalation)\b", re.IGNORECASE),
    re.compile(r"\b(path\s+traversal|directory\s+traversal|arbitrary\s+file)\b", re.IGNORECASE),
    re.compile(r"\b(vulnerability|exploit|remote\s+code\s+execution|token\s+leak|secret\s+leak)\b", re.IGNORECASE),
)

BUG_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(bug|crash(?:es|ed|ing)?|regression|segfault|freeze[sd]?|broken(?!\s+links?\b))\b", re.IGNORECASE),
    re.compile(r"\b(traceback|exception|stack\s*trace|error\s+code|unhandled)\b", re.IGNORECASE),
    re.compile(r"\b(typeerror|valueerror|keyerror|runtimeerror|nullpointer|syntaxerror)\b", re.IGNORECASE),
    re.compile(r"\b(fails?\s+to|does\s+not\s+work|doesn't\s+work|unexpected\s+behavior)\b", re.IGNORECASE),
)

DOC_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(docs?|documentation|readme|docstring|typo|spelling|broken\s+link|tutorial|guide)\b", re.IGNORECASE),
)

ENHANCEMENT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(feature\s+request|enhancement|proposal|rfc)\b", re.IGNORECASE),
    re.compile(r"\b(add\s+support\s+for|support\s+for|allow\s+configuring|would\s+be\s+nice|please\s+add)\b", re.IGNORECASE),
)

REPRO_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(steps?\s+to\s+reproduce|how\s+to\s+reproduce|reproduction\s+steps?|minimal\s+repro)", re.IGNORECASE),
    re.compile(r"(?:^|\n)\s*1[.)]\s+.+(?:\n\s*2[.)]\s+.+)", re.IGNORECASE),
)

ENV_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(environment|os|platform|version)\s*:", re.IGNORECASE),
    re.compile(r"\b(python|node|go|rust|java)\s*v?\d+\.\d+", re.IGNORECASE),
    re.compile(r"\b(ubuntu|debian|macos|windows\s*1[01]|linux|alpine)\b", re.IGNORECASE),
    re.compile(r"\bv?\d+\.\d+\.\d+\b"),
)


@dataclass
class TriageResult:
    title: str
    labels: List[str]
    priority: str
    is_security_high_priority: bool
    has_repro_steps: bool
    has_environment_info: bool
    missing_info: List[str] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def _matches_any(patterns: Sequence[re.Pattern[str]], text: str) -> bool:
    return any(p.search(text) for p in patterns)


def triage_issue(title: str, body: str) -> TriageResult:
    """Analyze an issue title and body to recommend labels, priority, and missing repro details."""
    clean_title = title.strip()
    clean_body = body.strip()
    combined = f"{clean_title}\n{clean_body}"

    labels: List[str] = []
    reasons: List[str] = []
    missing_info: List[str] = []

    is_security = _matches_any(SECURITY_PATTERNS, combined)
    is_bug = _matches_any(BUG_PATTERNS, combined)
    is_doc = _matches_any(DOC_PATTERNS, combined)
    is_enhancement = _matches_any(ENHANCEMENT_PATTERNS, combined)

    if is_security:
        labels.append("security")
        reasons.append("Matched security/vulnerability indicators; escalate for immediate maintainer review")

    if is_bug:
        labels.append("bug")
        reasons.append("Matched failure, crash, or exception indicators")

    if is_doc and not is_security:
        labels.append("documentation")
        reasons.append("Matched documentation, README, or typo keywords")

    if is_enhancement and not is_bug and not is_security:
        labels.append("enhancement")
        reasons.append("Matched feature request or enhancement phrasing")

    if not labels:
        labels.append("needs-triage")
        reasons.append("No high-confidence category detected; manual triage required")

    has_repro = _matches_any(REPRO_PATTERNS, clean_body)
    has_env = _matches_any(ENV_PATTERNS, clean_body)

    if "bug" in labels:
        if not has_repro:
            missing_info.append("reproduction steps")
        if not has_env:
            missing_info.append("environment/version details")
        if missing_info:
            labels.append("needs-repro")
            reasons.append(f"Bug report is missing {' and '.join(missing_info)}")

    if is_security:
        priority = "HIGH"
    elif "bug" in labels:
        priority = "MEDIUM"
    else:
        priority = "LOW"

    return TriageResult(
        title=clean_title,
        labels=labels,
        priority=priority,
        is_security_high_priority=is_security,
        has_repro_steps=has_repro,
        has_environment_info=has_env,
        missing_info=missing_info,
        reasons=reasons,
    )


def format_human_report(result: TriageResult) -> str:
    lines = [
        f"Issue: {result.title or '(untitled)'}",
        f"Recommended Labels: {', '.join(result.labels)}",
        f"Priority: {result.priority}" + (" [SECURITY ALERT]" if result.is_security_high_priority else ""),
    ]
    if result.missing_info:
        lines.append(f"Missing Details: {', '.join(result.missing_info)}")
    lines.append("Rationale:")
    for reason in result.reasons:
        lines.append(f"  - {reason}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="issue-triage-cli",
        description="Recommend GitHub issue labels, detect missing reproduction info, and flag security reports.",
    )
    parser.add_argument("--title", default="", help="Issue title string.")
    parser.add_argument("--body", default="", help="Issue body Markdown string.")
    parser.add_argument(
        "--body-file",
        type=Path,
        help="Path to a Markdown/text file containing the issue body.",
    )
    parser.add_argument(
        "--issue-json",
        type=Path,
        help="Path to a JSON file containing 'title' and 'body' fields (e.g. `gh issue view --json title,body`).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    title = args.title
    body = args.body

    try:
        if args.issue_json is not None:
            payload = json.loads(args.issue_json.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("--issue-json must contain a JSON object")
            title = str(payload.get("title") or title)
            body = str(payload.get("body") or body)

        if args.body_file is not None:
            body = args.body_file.read_text(encoding="utf-8")

        if not title.strip() and not body.strip():
            raise ValueError("Provide --title/--body, --body-file, or --issue-json.")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    result = triage_issue(title=title, body=body)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        print(format_human_report(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
