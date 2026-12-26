import unittest
from unittest.mock import patch

from finsec.auditors.host import Stat
from finsec.auditors.model import FAIL, PASS, UNKNOWN
from tests.test_auditors_host import FakeHost, finding, status

FILE = 0o100000
FOLDER = 0o040000
LINK = 0o120000
MODES = [
    ("SYS-002", {"/etc/passwd": FILE | 0o644, "/etc/shadow": FILE | 0o640}, PASS),
    ("SYS-002", {"/etc/passwd": FILE | 0o644, "/etc/shadow": FILE | 0o000}, PASS),
    ("SYS-002", {"/etc/passwd": FILE | 0o644}, UNKNOWN),
    ("SYS-002", {"/etc/shadow": FILE | 0o640}, UNKNOWN),
    ("SYS-002", {"/etc/passwd": FILE | 0o666}, FAIL),
    ("SYS-002", {"/etc/passwd": FILE | 0o666, "/etc/shadow": FILE | 0o640}, FAIL),
    ("SYS-002", {"/etc/passwd": FILE | 0o644, "/etc/shadow": FILE | 0o644}, FAIL),
    ("SYS-002", {"/etc/passwd": FILE | 0o644, "/etc/shadow": FILE | 0o604}, FAIL),
    ("SYS-002", {"/etc/passwd": FILE | 0o606, "/etc/shadow": FILE | 0o640}, FAIL),
    ("SYS-002", {"/etc/passwd": FILE | 0o644, "/etc/shadow": Stat(FILE | 0o600, 1000)}, FAIL),
    ("SYS-002", {}, UNKNOWN),
    ("FS-001", {"/etc/group": FILE | 0o644, "/etc/gshadow": FILE | 0o640, "/etc/shadow-": FILE | 0o600}, PASS),
    ("FS-001", {"/etc/group": FILE | 0o664}, FAIL),
    ("FS-001", {"/etc/group": FILE | 0o644, "/etc/gshadow-": FILE | 0o644}, FAIL),
    ("FS-001", {"/etc/group": Stat(FILE | 0o644, 1000)}, FAIL),
    ("FS-001", {}, UNKNOWN),
    ("FS-002", {"/etc/crontab": FILE | 0o600, "/etc/cron.d": FOLDER | 0o700, "/etc/cron.daily": FOLDER | 0o755}, PASS),
    ("FS-002", {"/etc/crontab": FILE | 0o644, "/etc/cron.d": FOLDER | 0o775}, FAIL),
    ("FS-002", {"/etc/crontab": FILE | 0o646}, FAIL),
    ("FS-002", {"/etc/cron.hourly": Stat(FOLDER | 0o755, 1000)}, FAIL),
    ("FS-002", {"/etc/cron.d": FOLDER | 0o755, "/etc/cron.d/job": FILE | 0o644}, PASS),
    ("FS-002", {"/etc/cron.d": FOLDER | 0o755, "/etc/cron.d/job": FILE | 0o664}, FAIL),
    ("FS-002", {"/etc/cron.d": FOLDER | 0o755, "/etc/cron.daily/job": Stat(FILE | 0o755, 1000)}, FAIL),
    ("FS-002", {}, UNKNOWN),
    ("FS-003", {"/tmp": FOLDER | 0o1777, "/var/tmp": FOLDER | 0o1777}, PASS),
    ("FS-003", {"/tmp": FOLDER | 0o755}, PASS),
    ("FS-003", {"/tmp": FOLDER | 0o1777, "/var/tmp": FOLDER | 0o777}, FAIL),
    ("FS-003", {}, UNKNOWN),
]
ROOT_MOUNT = "/dev/sda1 / ext4 rw,relatime 0 0\n"
MOUNTS = [
    (True, ROOT_MOUNT + "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime 0 0\n", PASS),
    (True, ROOT_MOUNT + "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n", FAIL),
    (True, ROOT_MOUNT + "tmpfs /tmp tmpfs rw,nosuid,nodev,noexec 0 0\n/dev/sdb1 /tmp ext4 rw 0 0\n", FAIL),
    (True, ROOT_MOUNT + "tmpfs /tmp/cache tmpfs rw,nosuid,nodev,noexec 0 0\n", FAIL),
    (True, None, UNKNOWN),
    (False, "# static table\ntmpfs /tmp tmpfs defaults,nodev,nosuid,noexec 0 0\n", PASS),
    (False, "tmpfs /tmp tmpfs defaults 0 0\n", FAIL),
    (False, "#tmpfs /tmp tmpfs nodev,nosuid,noexec 0 0\nUUID=1 / ext4 errors=remount-ro 0 1\n", UNKNOWN),
    (False, None, UNKNOWN),
]


class ModeTests(unittest.TestCase):
    def test_each_mode(self):
        for check_id, stats, expected in MODES:
            with self.subTest(check=check_id, stats=stats):
                self.assertEqual(status(check_id, FakeHost(stats=stats)), expected)

    def test_failure_names_the_path_and_the_excess(self):
        result = finding("SYS-002", FakeHost(stats={"/etc/passwd": FILE | 0o644, "/etc/shadow": FILE | 0o604}))
        self.assertEqual(result.details, "/etc/shadow has mode 0604, which grants more than 0640")

    def test_untrusted_or_denied_modes_are_unknown(self):
        stats = {"/etc/passwd": FILE | 0o644, "/etc/group": FILE | 0o644, "/etc/crontab": FILE | 0o600,
                 "/tmp": FOLDER | 0o1777}
        for check_id in ("SYS-002", "FS-001", "FS-002", "FS-003"):
            with self.subTest(check=check_id):
                self.assertEqual(status(check_id, FakeHost(stats=stats, modes_trusted=False)), UNKNOWN)
                self.assertEqual(status(check_id, FakeHost(stats=stats, denied=["/", "/etc"])), UNKNOWN)


class ShadowGroupTests(unittest.TestCase):
    GROUP = "root:x:0:\nshadow:x:42:\nusers:x:100:\n"

    def judge(self, check_id: str, path: str, found: Stat, group: str | None) -> str:
        files = {} if group is None else {"/etc/group": group}
        stats = {"/etc/passwd": FILE | 0o644, "/etc/shadow": FILE | 0o640, path: found}
        return status(check_id, FakeHost(files, stats=stats))

    def test_group_that_can_read_hashes_must_be_root_or_shadow(self):
        cases = [(0o640, 0, self.GROUP, PASS), (0o640, 42, self.GROUP, PASS), (0o640, 100, self.GROUP, FAIL),
                 (0o600, 100, self.GROUP, PASS), (0o640, 42, None, UNKNOWN), (0o640, 42, "root:x:0:\n", UNKNOWN)]
        for check_id, path in (("SYS-002", "/etc/shadow"), ("FS-001", "/etc/gshadow")):
            for mode, gid, group, expected in cases:
                with self.subTest(path=path, mode=mode, gid=gid, group=group):
                    self.assertEqual(self.judge(check_id, path, Stat(FILE | mode, 0, gid), group), expected)


class CronEntryTests(unittest.TestCase):
    def test_entry_that_cannot_be_inspected_is_unknown(self):
        stats = {"/etc/cron.d": FOLDER | 0o755, "/etc/cron.d/job": FILE | 0o644}
        self.assertEqual(status("FS-002", FakeHost(stats=stats, denied=["/etc/cron.d"])), UNKNOWN)


class MountTests(unittest.TestCase):
    def test_tmp_mount_options(self):
        for live, table, expected in MOUNTS:
            path = "/proc/mounts" if live else "/etc/fstab"
            files = {} if table is None else {path: table}
            with self.subTest(live=live, table=table):
                self.assertEqual(status("FS-004", FakeHost(files, live=live)), expected)


class WalkTests(unittest.TestCase):
    FILES = {"/etc/passwd": "", "/etc/ssh/sshd_config": "", "/etc/ssl/private/key.pem": "", "/etc/mtab": ""}

    def test_clean_tree_passes_and_links_are_not_followed(self):
        result = finding("FS-005", FakeHost(self.FILES, stats={"/etc/mtab": LINK | 0o777}))
        self.assertEqual(result.status, PASS)
        self.assertEqual(result.details, "7 entries inspected under /etc")

    def test_world_writable_file_or_directory_fails(self):
        stats = {"/etc/passwd": FILE | 0o666, "/etc/ssh": FOLDER | 0o777}
        result = finding("FS-005", FakeHost(self.FILES, stats=stats))
        self.assertEqual(result.status, FAIL)
        self.assertEqual(result.details, "world writable: /etc/passwd, /etc/ssh")

    def test_directory_that_cannot_be_listed_is_unknown_unless_something_was_found(self):
        result = finding("FS-005", FakeHost(self.FILES, denied=["/etc/ssl/private"]))
        self.assertEqual(result.status, UNKNOWN)
        self.assertIn("/etc/ssl/private", result.details)
        found = FakeHost(self.FILES, stats={"/etc/passwd": FILE | 0o666}, denied=["/etc/ssl/private"])
        self.assertEqual(status("FS-005", found), FAIL)

    def test_walk_is_bounded(self):
        with patch("finsec.auditors.filesystem.WALK_LIMIT", 2):
            result = finding("FS-005", FakeHost(self.FILES))
        self.assertEqual(result.status, UNKNOWN)
        self.assertIn("not inspected", result.details)

    def test_missing_tree_and_untrusted_modes_are_unknown(self):
        self.assertEqual(status("FS-005", FakeHost()), UNKNOWN)
        self.assertEqual(status("FS-005", FakeHost(self.FILES, modes_trusted=False)), UNKNOWN)
