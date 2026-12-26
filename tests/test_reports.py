import contextlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from finsec.auditors.model import Finding, Severity
from finsec.cli import cli
from finsec.reports import compare, snapshot, validate


class ReportTests(unittest.TestCase):
    def test_transitions(self):
        old = {"a": "fail", "b": "pass", "c": "fail", "d": "fail"}
        new = {"a": "pass", "b": "fail", "c": "fail", "e": "fail"}
        self.assertEqual(compare(old, new), {
            "resolved": ["a"], "regressed": ["b", "e"], "still_failing": ["c"],
            "missing": ["d"], "added": ["e"], "unknown": [],
        })

    def test_unknown_is_not_a_fix(self):
        self.assertEqual(compare({"a": "unknown"}, {"a": "pass"})["unknown"], ["a"])

    def test_invalid_inputs(self):
        row = {"id": "a", "status": "pass"}
        for checks in [[], [row, row], [None], [{}], [{"id": "a", "status": True}]]:
            with self.subTest(checks=checks), self.assertRaises(ValueError):
                validate({"schema": "finsec/v1", "checks": checks})
        with self.assertRaises(ValueError):
            validate({"schema": "other", "checks": [row]})

    def test_inaccessible_ssh(self):
        finding = Finding("SSH-000", "", "", Severity.MEDIUM, "", "", "unknown")
        self.assertEqual(validate(snapshot([finding])), {"SSH-000": "unknown"})

    @patch("finsec.auditors.commands.run_linux_audit")
    def test_export_and_compare(self, audit):
        runner = CliRunner()
        with tempfile.TemporaryDirectory() as folder, contextlib.chdir(folder):
            args = ["audit", "linux", "-o", "old.json"]
            audit.return_value = [Finding("A", "A", "", Severity.LOW, "", "", "pass", "private")]
            self.assertEqual(runner.invoke(cli, args).exit_code, 0)
            self.assertNotIn("private", Path("old.json").read_text())
            self.assertEqual(runner.invoke(cli, args).exit_code, 1)
            for key, status, code in [("A", "pass", 0), ("A", "fail", 1), ("B", "fail", 2)]:
                report = {"schema": "finsec/v1", "checks": [{"id": key, "status": status}]}
                Path("new.json").write_text(json.dumps(report))
                result = runner.invoke(cli, ["diff", "old.json", "new.json"])
                self.assertEqual(result.exit_code, code, result.output)
                self.assertIn("resolved", json.loads(result.output))
            Path("new.json").write_text("{")
            self.assertEqual(runner.invoke(cli, ["diff", "old.json", "new.json"]).exit_code, 2)
            self.assertEqual(audit.call_count, 2)
