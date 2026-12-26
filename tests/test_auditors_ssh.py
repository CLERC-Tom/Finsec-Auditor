import unittest

from finsec.auditors import sshd_config
from finsec.auditors.host import Stat
from finsec.auditors.model import FAIL, PASS, UNKNOWN
from finsec.auditors.registry import FAMILIES
from tests.test_auditors_host import FakeHost, finding, status

MAIN = "/etc/ssh/sshd_config"
DROP_INS = "/etc/ssh/sshd_config.d"
INCLUDE = f"Include {DROP_INS}/*.conf\n"
SSH_IDS = [check.check_id for check in FAMILIES["ssh"]]

SETTINGS = [
    ("SSH-001", "PermitRootLogin no", PASS),
    ("SSH-001", "PermitRootLogin prohibit-password", PASS),
    ("SSH-001", "PermitRootLogin without-password", PASS),
    ("SSH-001", "PermitRootLogin forced-commands-only", PASS),
    ("SSH-001", "PermitRootLogin yes", FAIL),
    ("SSH-001", "", UNKNOWN),
    ("SSH-002", "PasswordAuthentication no", PASS),
    ("SSH-002", "PasswordAuthentication yes", FAIL),
    ("SSH-002", "", FAIL),
    ("SSH-003", "Port 2222", PASS),
    ("SSH-003", "Port 22\nListenAddress [::]:2200\nListenAddress 10.0.0.1:2200", PASS),
    ("SSH-003", "", FAIL),
    ("SSH-003", "Port 2222\nPort 22", FAIL),
    ("SSH-003", "Port 2222\nListenAddress 0.0.0.0:22", FAIL),
    ("SSH-003", "Port 2222\nListenAddress ::", PASS),
    ("SSH-003", "Port ssh", UNKNOWN),
    ("SSH-004", "MaxAuthTries 4", PASS),
    ("SSH-004", "MaxAuthTries 5", FAIL),
    ("SSH-004", "", FAIL),
    ("SSH-004", "MaxAuthTries many", UNKNOWN),
    ("SSH-005", "", PASS),
    ("SSH-005", "PermitEmptyPasswords yes", FAIL),
    ("SSH-006", "", PASS),
    ("SSH-006", "X11Forwarding no", PASS),
    ("SSH-006", "X11Forwarding yes", FAIL),
    ("SSH-007", "ClientAliveInterval 15", PASS),
    ("SSH-007", "ClientAliveInterval 5m\nClientAliveCountMax 2", PASS),
    ("SSH-007", "", FAIL),
    ("SSH-007", "ClientAliveInterval 0", FAIL),
    ("SSH-007", "ClientAliveInterval 15\nClientAliveCountMax 0", UNKNOWN),
    ("SSH-007", "ClientAliveInterval often", UNKNOWN),
    ("SSH-008", "LoginGraceTime 60", PASS),
    ("SSH-008", "LoginGraceTime 1m", PASS),
    ("SSH-008", "", FAIL),
    ("SSH-008", "LoginGraceTime 0", FAIL),
    ("SSH-008", "LoginGraceTime 2m", FAIL),
    ("SSH-008", "LoginGraceTime soon", UNKNOWN),
    ("SSH-009", "", PASS),
    ("SSH-009", "HostbasedAuthentication yes", FAIL),
    ("SSH-011", "PasswordAuthentication no\nPasswordAuthentication NO", PASS),
    ("SSH-011", "MaxAuthTries 3\nMaxAuthTries 10", FAIL),
]


def host(main: str, drop_ins=None, **options) -> FakeHost:
    files = {MAIN: main}
    for name, text in (drop_ins or {}).items():
        files[f"{DROP_INS}/{name}"] = text
    return FakeHost(files, **options)


class SettingTests(unittest.TestCase):
    def test_each_setting(self):
        for check_id, text, expected in SETTINGS:
            with self.subTest(check=check_id, text=text):
                self.assertEqual(status(check_id, host(text)), expected)

    def test_syntax_variants_are_read_like_sshd_does(self):
        variants = ["permitrootlogin=NO", 'PermitRootLogin "no"', "PermitRootLogin no # trailing",
                    "  PermitRootLogin\tno", "#PermitRootLogin yes\nPermitRootLogin no", "PermitRootLogin = no"]
        for text in variants:
            with self.subTest(text=text):
                self.assertEqual(status("SSH-001", host(text)), PASS)

    def test_first_value_wins_inside_one_file(self):
        self.assertEqual(status("SSH-002", host("PasswordAuthentication no\nPasswordAuthentication yes")), PASS)
        self.assertEqual(status("SSH-002", host("PasswordAuthentication yes\nPasswordAuthentication no")), FAIL)

    def test_time_formats(self):
        self.assertEqual(sshd_config.seconds("90"), 90)
        self.assertEqual(sshd_config.seconds("1h30m"), 5400)
        for text in ("", "m", "1x", "1 m"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                sshd_config.seconds(text)


class IncludeTests(unittest.TestCase):
    def test_drop_in_included_first_beats_the_main_file(self):
        target = host(INCLUDE + "PasswordAuthentication no\n", {"50-cloud-init.conf": "PasswordAuthentication yes\n"})
        result = finding("SSH-002", target)
        self.assertEqual(result.status, FAIL)
        self.assertIn(f"{DROP_INS}/50-cloud-init.conf:1", result.details)
        shadowed = finding("SSH-011", target)
        self.assertEqual(shadowed.status, FAIL)
        self.assertIn(f"{MAIN}:2", shadowed.details)

    def test_drop_in_included_last_loses(self):
        target = host("PasswordAuthentication no\n" + INCLUDE, {"50-cloud-init.conf": "PasswordAuthentication yes\n"})
        self.assertEqual(status("SSH-002", target), PASS)

    def test_drop_ins_are_read_in_lexical_order(self):
        drop_ins = {"20-late.conf": "PasswordAuthentication yes\n", "10-early.conf": "PasswordAuthentication no\n"}
        self.assertEqual(status("SSH-002", host(INCLUDE, drop_ins)), PASS)

    def test_drop_in_is_ignored_without_an_include_or_a_matching_name(self):
        drop_ins = {"weak.conf": "PasswordAuthentication yes\n"}
        self.assertEqual(status("SSH-002", host("PasswordAuthentication no\n", drop_ins)), PASS)
        ignored = {"weak.conf.disabled": "PasswordAuthentication yes\n", ".hidden.conf": "PasswordAuthentication yes\n"}
        self.assertEqual(status("SSH-002", host(INCLUDE + "PasswordAuthentication no\n", ignored)), PASS)

    def test_relative_include_is_resolved_under_etc_ssh(self):
        target = host("Include sshd_config.d/*.conf missing.conf\n", {"a.conf": "PermitRootLogin no\n"})
        self.assertEqual(status("SSH-001", target), PASS)
        self.assertEqual(finding("SSH-000", target).details, f"read {MAIN}, {DROP_INS}/a.conf")

    def test_include_loop_is_unknown(self):
        self.assertEqual(status("SSH-000", host(f"Include {MAIN}\n")), UNKNOWN)

    def test_unreadable_file_makes_every_ssh_check_unknown(self):
        blocked = host(INCLUDE + "PermitRootLogin no\n", {"a.conf": ""}, denied=[f"{DROP_INS}/a.conf"])
        for target in (blocked, FakeHost(), FakeHost({MAIN: ""}, denied=[MAIN])):
            for check_id in SSH_IDS:
                with self.subTest(check=check_id, files=sorted(target.files)):
                    self.assertEqual(status(check_id, target), UNKNOWN)

    def test_readable_configuration_passes_the_access_check(self):
        self.assertEqual(status("SSH-000", host("")), PASS)


class MatchTests(unittest.TestCase):
    def test_conditional_value_is_never_read_as_global(self):
        only_matched = host("Match User deploy\n  PermitRootLogin no\n  PasswordAuthentication no\n")
        self.assertEqual(status("SSH-001", only_matched), UNKNOWN)
        self.assertEqual(status("SSH-002", only_matched), FAIL)

    def test_conditional_weakening_is_unknown_with_its_place(self):
        target = host("PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n")
        result = finding("SSH-002", target)
        self.assertEqual(result.status, UNKNOWN)
        self.assertIn("Match Address 10.0.0.0/8", result.details)
        self.assertIn(f"{MAIN}:3", result.details)

    def test_conditional_hardening_does_not_rescue_a_weak_global_value(self):
        target = host("PasswordAuthentication yes\nMatch User admin\n  PasswordAuthentication no\n")
        self.assertEqual(status("SSH-002", target), FAIL)

    def test_match_all_overrides_the_global_value(self):
        weakened = finding("SSH-002", host("PasswordAuthentication no\nMatch all\n  PasswordAuthentication yes\n"))
        self.assertEqual(weakened.status, FAIL)
        self.assertIn(f"under Match all at {MAIN}:3", weakened.details)
        hardened = host("PasswordAuthentication yes\nMatch All\nPasswordAuthentication no\n")
        self.assertEqual(status("SSH-002", hardened), PASS)
        self.assertEqual(status("SSH-001", host("Match all\nPermitRootLogin no\n")), PASS)

    def test_only_blocks_before_match_all_can_make_an_exception(self):
        before = "Match User old\n  MaxAuthTries 9\nMatch all\n  MaxAuthTries 3\n"
        after = "Match all\n  MaxAuthTries 3\nMatch User old\n  MaxAuthTries 9\n"
        self.assertEqual(status("SSH-004", host(before)), UNKNOWN)
        self.assertEqual(status("SSH-004", host(after)), PASS)

    def test_match_block_ends_with_the_included_file(self):
        drop_ins = {"sftp.conf": "Match Group sftp\n  X11Forwarding yes\n"}
        target = host(INCLUDE + "PermitEmptyPasswords yes\n", drop_ins)
        self.assertEqual(status("SSH-005", target), FAIL)
        self.assertEqual(status("SSH-006", target), UNKNOWN)

    def test_include_inside_a_match_block_is_conditional(self):
        target = host("Match User deploy\n" + INCLUDE, {"a.conf": "PasswordAuthentication no\n"})
        self.assertEqual(status("SSH-002", target), FAIL)

    def test_conflict_inside_match_blocks_is_not_shadowing(self):
        target = host("MaxAuthTries 3\nMatch User a\n  MaxAuthTries 2\n")
        self.assertEqual(status("SSH-011", target), PASS)


class KeyboardInteractiveTests(unittest.TestCase):
    def test_pam_prompt_keeps_the_password_possible(self):
        base = "PasswordAuthentication no\n"
        cases = [("UsePAM yes", UNKNOWN), ("UsePAM yes\nKbdInteractiveAuthentication yes", UNKNOWN),
                 ("UsePAM yes\nChallengeResponseAuthentication yes", UNKNOWN),
                 ("UsePAM yes\nKbdInteractiveAuthentication no\nMatch User a\n KbdInteractiveAuthentication yes",
                  UNKNOWN),
                 ("UsePAM yes\nKbdInteractiveAuthentication no", PASS),
                 ("UsePAM yes\nChallengeResponseAuthentication no", PASS),
                 ("KbdInteractiveAuthentication yes", PASS)]
        for text, expected in cases:
            with self.subTest(text=text):
                self.assertEqual(status("SSH-002", host(base + text)), expected)

    def test_reason_names_both_settings(self):
        details = finding("SSH-002", host("PasswordAuthentication no\nUsePAM yes")).details
        self.assertIn("UsePAM", details)
        self.assertIn("KbdInteractiveAuthentication", details)


class SocketActivationTests(unittest.TestCase):
    def test_socket_drop_ins_prevent_a_pass_only(self):
        override = "/etc/systemd/system/ssh.socket.d/listen.conf"
        for port, expected in (("Port 2222", UNKNOWN), ("Port 22", FAIL)):
            with self.subTest(port=port):
                target = FakeHost({MAIN: port, override: "[Socket]\n"})
                self.assertEqual(status("SSH-003", target), expected)


class FilePermissionTests(unittest.TestCase):
    def target(self, **options) -> FakeHost:
        return host(INCLUDE, {"a.conf": ""}, **options)

    def test_private_files_pass(self):
        stats = {MAIN: 0o100600, f"{DROP_INS}/a.conf": 0o100400}
        self.assertEqual(status("SSH-010", self.target(stats=stats)), PASS)

    def test_readable_or_foreign_file_fails(self):
        readable = finding("SSH-010", self.target(stats={MAIN: 0o100600, f"{DROP_INS}/a.conf": 0o100644}))
        self.assertEqual(readable.status, FAIL)
        self.assertIn(f"{DROP_INS}/a.conf has mode 0644", readable.details)
        foreign = {MAIN: Stat(0o100600, 1000), f"{DROP_INS}/a.conf": 0o100600}
        self.assertEqual(status("SSH-010", self.target(stats=foreign)), FAIL)

    def test_untrusted_modes_are_unknown(self):
        self.assertEqual(status("SSH-010", self.target(modes_trusted=False)), UNKNOWN)
