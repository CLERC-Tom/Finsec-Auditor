import contextlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from click.testing import CliRunner

from finsec.auditors import catalog
from finsec.auditors.model import FAIL, PASS, UNKNOWN, Finding, Severity, tally
from finsec.auditors.registry import FAMILIES, audit
from finsec.cli import cli
from finsec.errors import Invalid
from finsec.reports import compare, snapshot, validate
from tests.test_auditors_host import FakeHost

MAPPING = r"^DORA Art\. \d+(\(\d\)(\([a-f]\))?)? \| ISO/IEC 27001:2022 A\.[58]\.\d+ \| CIS: \w"
LEGACY_IDS = {"SSH-000", "SSH-001", "SSH-002", "SSH-003", "SSH-004", "FW-001", "SYS-001", "SYS-002", "SYS-003"}
TREE = {
    "etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nPermitRootLogin no\n",
    "etc/ssh/sshd_config.d/50-cloud-init.conf": "PasswordAuthentication yes\n",
    "etc/passwd": "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n",
    "etc/shadow": "root:!:19000::::::\ntoor::19000::::::\n",
    "etc/login.defs": "PASS_MAX_DAYS 99999\nENCRYPT_METHOD SHA512\n",
    "etc/sysctl.d/60-net.conf": "net.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n",
    "etc/sudoers": "root ALL=(ALL) ALL\n",
}


class CatalogueTests(unittest.TestCase):
    def test_every_check_is_listed_once_with_complete_text(self):
        checks = [check for family in FAMILIES.values() for check in family]
        self.assertEqual(len({check.check_id for check in checks}), len(checks))
        for check in checks:
            with self.subTest(check=check.check_id):
                self.assertIsInstance(check.severity, Severity)
                for text in (check.title, check.description, check.remediation):
                    self.assertTrue(text.strip())
                self.assertRegex(check.mapping, MAPPING)

    def test_titles_cover_the_original_and_the_new_checks(self):
        titles = catalog.titles()
        self.assertLessEqual(LEGACY_IDS, set(titles))
        self.assertEqual(len(titles), sum(len(family) for family in FAMILIES.values()))
        self.assertGreaterEqual(len(titles) - len(LEGACY_IDS), 25)
        self.assertEqual(titles["FW-001"], "A host firewall is active")

    def test_catalogue_command(self):
        result = CliRunner().invoke(cli, ["audit", "checks", "--json"])
        self.assertEqual(result.exit_code, 0, result.output)
        rows = json.loads(result.output)
        self.assertEqual({row["id"]: row["title"] for row in rows}, catalog.titles())
        self.assertEqual({row["family"] for row in rows}, set(FAMILIES))
        self.assertEqual(set(rows[0]), {"id", "family", "severity", "title", "mapping"})
        self.assertIn("SSH-001", CliRunner().invoke(cli, ["audit", "checks"]).output)


class RunTests(unittest.TestCase):
    def test_host_that_answers_nothing_gives_only_unknown_results(self):
        findings = audit(FakeHost())
        decided = {finding.check_id: finding.status for finding in findings if finding.status != UNKNOWN}
        self.assertEqual(decided, {})
        self.assertTrue(all(finding.details for finding in findings))
        self.assertEqual(tally(audit(FakeHost(), ["ssh", "network"]))["score"], None)

    def test_snapshot_keeps_unknown_results_and_diff_reports_them(self):
        files = {"/etc/ssh/sshd_config": "PermitRootLogin no\nPasswordAuthentication yes\n"}
        report = snapshot(audit(FakeHost(files), ["ssh"]))
        statuses = validate(report)
        self.assertEqual((statuses["SSH-001"], statuses["SSH-002"], statuses["SSH-000"]), (PASS, FAIL, PASS))
        blind = validate(snapshot(audit(FakeHost(), ["ssh"])))
        self.assertEqual(set(blind.values()), {UNKNOWN})
        changes = compare(statuses, blind)
        self.assertEqual(changes["unknown"], sorted(statuses))
        self.assertEqual(changes["resolved"] + changes["regressed"] + changes["missing"], [])

    def test_score_ignores_unknown_results(self):
        findings = [Finding(str(number), "", "", Severity.LOW, "", "", state)
                    for number, state in enumerate([PASS, PASS, PASS, FAIL, UNKNOWN, UNKNOWN])]
        self.assertEqual(tally(findings), {PASS: 3, FAIL: 1, UNKNOWN: 2, "decided": 4, "score": 75})
        self.assertTrue(findings[0].passed)
        self.assertFalse(findings[4].passed)

    def test_unknown_family_is_refused(self):
        with self.assertRaises(Invalid):
            audit(FakeHost(), ["ssh", "cloud"])


class CommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "image"
        for name, text in TREE.items():
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        self.runner = CliRunner()

    def run_audit(self, *extra: str) -> dict:
        result = self.runner.invoke(cli, ["audit", "linux", "--root", str(self.root), "--json", *extra])
        self.assertEqual(result.exit_code, 0, result.output)
        return {row["id"]: row for row in json.loads(result.output)}

    def test_offline_root_is_audited_from_its_files(self):
        rows = self.run_audit()
        self.assertEqual(set(rows), set(catalog.titles()))
        expected = {"SSH-001": PASS, "SSH-002": FAIL, "SSH-011": FAIL, "ACC-001": FAIL, "SYS-003": FAIL,
                    "ACC-002": FAIL, "ACC-003": PASS, "ACC-005": PASS, "NET-001": PASS, "NET-005": UNKNOWN,
                    "FW-001": UNKNOWN, "SYS-004": UNKNOWN}
        self.assertEqual({key: rows[key]["status"] for key in expected}, expected)
        self.assertIn("50-cloud-init.conf:1", rows["SSH-002"]["details"])
        self.assertIn("toor", rows["ACC-001"]["details"])

    @unittest.skipIf(os.geteuid() == 0, "a tree written by root keeps its owners")
    def test_modes_of_a_tree_extracted_without_privileges_are_unknown(self):
        rows = self.run_audit("--only", "filesystem")
        self.assertEqual({row["status"] for row in rows.values()} - {UNKNOWN}, set())
        self.assertIn("not preserved", rows["SYS-002"]["details"])

    def test_only_limits_the_families(self):
        rows = self.run_audit("--only", "ssh", "--only", "accounts")
        self.assertEqual({row["family"] for row in rows.values()}, {"ssh", "accounts"})
        refused = self.runner.invoke(cli, ["audit", "linux", "--root", str(self.root), "--only", "cloud"])
        self.assertEqual(refused.exit_code, 2)

    def test_table_ends_with_counts_and_a_score_on_decided_checks(self):
        result = self.runner.invoke(cli, ["audit", "linux", "--root", str(self.root), "--only", "accounts"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("To review", result.output)
        last = result.output.strip().splitlines()[-1]
        self.assertEqual(last, "2 pass, 3 fail, 1 unknown. Score 40% of the 5 decided checks, "
                               "1 unknown checks are not counted.")

    def test_snapshot_is_written_once_with_statuses_only(self):
        with contextlib.chdir(self.root.parent):
            args = ["audit", "linux", "--root", str(self.root), "--only", "ssh", "--output", "run.json"]
            self.assertEqual(self.runner.invoke(cli, args).exit_code, 0)
            report = json.loads(Path("run.json").read_text(encoding="utf-8"))
            self.assertEqual(self.runner.invoke(cli, args).exit_code, 1)
        self.assertEqual(report["schema"], "finsec/v1")
        self.assertIn({"id": "SSH-002", "status": "fail"}, report["checks"])
        self.assertEqual({key for row in report["checks"] for key in row}, {"id", "status"})

    def test_root_must_look_like_a_linux_tree(self):
        result = self.runner.invoke(cli, ["audit", "linux", "--root", str(self.root.parent)])
        self.assertEqual(result.exit_code, 1)
        self.assertIn("no etc directory", result.output)

    @unittest.skipIf(sys.platform == "linux", "the live audit runs on Linux")
    def test_live_audit_is_refused_outside_linux(self):
        result = self.runner.invoke(cli, ["audit", "linux"])
        self.assertEqual(result.exit_code, 1)
        self.assertIn("--root", result.output)

    def test_removed_commands_are_gone(self):
        for name in ("aws", "all"):
            with self.subTest(command=name):
                self.assertEqual(self.runner.invoke(cli, ["audit", name]).exit_code, 2)
