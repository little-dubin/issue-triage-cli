# issue-triage-cli

Automatically recommend GitHub Issue labels, detect incomplete bug reports missing reproduction steps, and surface high-priority security disclosures—using only the Python standard library.

## Why

Open-source maintainers spend hours asking reporters for basic reproduction steps or hunting through backlogs for buried security reports. `issue-triage-cli` provides deterministic, zero-dependency issue classification that slots directly into GitHub Actions or local maintainer scripts.

## Features

- **Zero dependencies**: Pure Python 3.9+ standard library implementation.
- **Automated label recommendations**: Classifies issues into `security`, `bug`, `documentation`, `enhancement`, or `needs-triage`.
- **Reproduction completeness check**: Inspects `bug` reports for reproduction steps and environment/version metadata, automatically appending `needs-repro` when either is missing.
- **High-priority security escalation**: Flags vulnerability disclosures (CVE references, XSS/SQLi/RCE/SSRF, auth bypass, secret leaks) as `HIGH` priority.
- **GitHub CLI friendly**: Accepts `--title` / `--body`, `--body-file`, or `--issue-json` (compatible with `gh issue view --json title,body`) and supports `--json` output.

## Usage

Triage an issue directly from title and body arguments:

```bash
python src/issue_triage_cli.py \
  --title "CLI crashes with ValueError on empty input" \
  --body "Running the command throws ValueError immediately."
```

Triage an exported GitHub Issue JSON payload and emit JSON:

```bash
gh issue view 42 --json title,body > issue.json
python src/issue_triage_cli.py --issue-json issue.json --json
```

## Example Output

Human-readable output:

```text
Issue: CLI crashes with ValueError on empty input
Recommended Labels: bug, needs-repro
Priority: MEDIUM
Missing Details: reproduction steps, environment/version details
Rationale:
  - Matched failure, crash, or exception indicators
  - Bug report is missing reproduction steps and environment/version details
```

JSON output (`--json`):

```json
{
  "title": "CLI crashes with ValueError on empty input",
  "labels": [
    "bug",
    "needs-repro"
  ],
  "priority": "MEDIUM",
  "is_security_high_priority": false,
  "has_repro_steps": false,
  "has_environment_info": false,
  "missing_info": [
    "reproduction steps",
    "environment/version details"
  ],
  "reasons": [
    "Matched failure, crash, or exception indicators",
    "Bug report is missing reproduction steps and environment/version details"
  ]
}
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT License — Copyright (c) 2026 Shante Dubin. See [LICENSE](LICENSE).
