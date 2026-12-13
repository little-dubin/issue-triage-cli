import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import issue_triage_cli as itc


class TestIssueTriageCli(unittest.TestCase):
    def test_security_issue_marked_high_priority(self) -> None:
        result = itc.triage_issue(
            title="Potential SQL injection in search filter endpoint",
            body="Unsanitized query parameter allows auth bypass and SQL injection.",
        )
        self.assertIn("security", result.labels)
        self.assertTrue(result.is_security_high_priority)
        self.assertEqual(result.priority, "HIGH")

    def test_bug_missing_repro_gets_needs_repro_label(self) -> None:
        result = itc.triage_issue(
            title="CLI crashes with ValueError on startup",
            body="Running the tool throws an unhandled ValueError exception every time.",
        )
        self.assertIn("bug", result.labels)
        self.assertIn("needs-repro", result.labels)
        self.assertFalse(result.has_repro_steps)
        self.assertFalse(result.has_environment_info)

    def test_complete_bug_report_does_not_get_needs_repro(self) -> None:
        body = """
### Steps to Reproduce
1. Run `mytool --config empty.yml`
2. Observe TypeError traceback

### Environment
- OS: Ubuntu 24.04
- Python 3.11.8
"""
        result = itc.triage_issue(
            title="TypeError when loading empty config file",
            body=body,
        )
        self.assertIn("bug", result.labels)
        self.assertNotIn("needs-repro", result.labels)
        self.assertTrue(result.has_repro_steps)
        self.assertTrue(result.has_environment_info)

    def test_documentation_and_enhancement_classification(self) -> None:
        doc_res = itc.triage_issue(
            title="Fix typo and broken link in README installation guide",
            body="The quickstart section in README.md links to a 404 page.",
        )
        self.assertEqual(doc_res.labels, ["documentation"])

        feat_res = itc.triage_issue(
            title="Feature request: add support for SARIF output",
            body="It would be nice to allow configuring SARIF export for GitHub code scanning.",
        )
        self.assertEqual(feat_res.labels, ["enhancement"])

    def test_ambiguous_issue_falls_back_to_needs_triage(self) -> None:
        result = itc.triage_issue(
            title="Question about project roadmap",
            body="Curious how the maintainer team plans Q3 milestones.",
        )
        self.assertEqual(result.labels, ["needs-triage"])
        self.assertEqual(result.priority, "LOW")

    def test_cli_issue_json_input_and_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            issue_file = Path(tmp) / "issue.json"
            issue_file.write_text(
                json.dumps(
                    {
                        "title": "Crash when parsing malformed token",
                        "body": "App crashes immediately without logs.",
                    }
                ),
                encoding="utf-8",
            )
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = itc.main(["--issue-json", str(issue_file), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertIn("bug", payload["labels"])
            self.assertIn("needs-repro", payload["labels"])


if __name__ == "__main__":
    unittest.main()
