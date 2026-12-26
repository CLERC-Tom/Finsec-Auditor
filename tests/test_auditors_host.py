import os
import stat
import tempfile
import unittest
from pathlib import Path

from finsec.auditors.host import Absent, LiveHost, OfflineHost, Result, Stat, Unavailable, exists, offline
from finsec.auditors.model import Finding
from finsec.auditors.registry import FAMILIES, evaluate
from finsec.errors import Invalid


class FakeHost:
    def __init__(self, files=None, stats=None, commands=None, denied=(), live=True, modes_trusted=True):
        self.files = dict(files or {})
        self.stats = dict(stats or {})
        self.commands = dict(commands or {})
        self.denied = set(denied)
        self.live = live
        self.modes_trusted = modes_trusted

    def known(self) -> set[str]:
        return set(self.files) | set(self.stats)

    def below(self, path: str) -> set[str]:
        prefix = path.rstrip("/") + "/"
        return {other[len(prefix):].split("/")[0] for other in self.known() if other.startswith(prefix)}

    def guard(self, path: str, itself: bool = True) -> None:
        parts = path.split("/")
        needed = {"/".join(parts[:count]) or "/" for count in range(1, len(parts))}
        if itself:
            needed.add(path)
        if needed & self.denied:
            raise Unavailable(f"{path}: Permission denied")

    def read(self, path: str) -> str:
        self.guard(path)
        if path not in self.files:
            raise Absent(f"{path} does not exist")
        return self.files[path]

    def listdir(self, path: str) -> list[str]:
        self.guard(path)
        names = self.below(path)
        if not names and path not in self.stats:
            raise Absent(f"{path} does not exist")
        return sorted(names)

    def stat(self, path: str, follow: bool = True) -> Stat:
        self.guard(path, itself=False)
        if not self.modes_trusted:
            raise Unavailable("owners and modes were not preserved")
        known = self.stats.get(path)
        if isinstance(known, Stat):
            return known
        if known is not None:
            return Stat(known, 0)
        if path in self.files:
            return Stat(0o100644, 0)
        if self.below(path):
            return Stat(0o040755, 0)
        raise Absent(f"{path} does not exist")

    def run(self, argv: list[str]) -> Result:
        if not self.live:
            raise Unavailable(f"{argv[0]} is not run against an offline root")
        answer = self.commands.get(" ".join(argv))
        if answer is None:
            raise Absent(f"{argv[0]} is not installed")
        if isinstance(answer, str):
            return Result(0, answer, "")
        return Result(*answer)


def finding(check_id: str, host) -> Finding:
    for family, checks in FAMILIES.items():
        for check in checks:
            if check.check_id == check_id:
                return evaluate(check, family, host)
    raise KeyError(check_id)


def status(check_id: str, host) -> str:
    return finding(check_id, host).status


class TreeCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write(self, path: str, text: str = "") -> Path:
        target = self.root / path.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return target


class LiveHostTests(TreeCase):
    def test_reads_lists_and_stats_real_files(self):
        target = self.write("b.conf", "value\n")
        self.write("a.conf")
        target.chmod(0o640)
        host = LiveHost()
        self.assertEqual(host.read(str(target)), "value\n")
        self.assertEqual(host.listdir(str(self.root)), ["a.conf", "b.conf"])
        self.assertEqual(stat.S_IMODE(host.stat(str(target)).mode), 0o640)
        self.assertEqual(host.stat(str(target)).uid, os.geteuid())

    def test_missing_path_is_absent(self):
        host = LiveHost()
        missing = str(self.root / "missing")
        for action in (host.read, host.listdir, host.stat):
            with self.subTest(action=action.__name__), self.assertRaises(Absent):
                action(missing)

    @unittest.skipIf(os.geteuid() == 0, "root reads every file")
    def test_permission_denied_is_unavailable_but_not_absent(self):
        target = self.write("secret", "x")
        target.chmod(0)
        with self.assertRaises(Unavailable) as caught:
            LiveHost().read(str(target))
        self.assertNotIsInstance(caught.exception, Absent)
        self.assertIn("Permission denied", str(caught.exception))

    def test_stat_can_inspect_the_link_itself(self):
        self.write("target")
        (self.root / "link").symlink_to("target")
        host = LiveHost()
        self.assertTrue(stat.S_ISLNK(host.stat(str(self.root / "link"), follow=False).mode))
        self.assertTrue(stat.S_ISREG(host.stat(str(self.root / "link")).mode))

    def test_command_arguments_never_reach_a_shell(self):
        result = LiveHost().run(["echo", "$HOME; id"])
        self.assertEqual((result.code, result.stdout), (0, "$HOME; id\n"))

    def test_commands_run_with_a_fixed_locale(self):
        self.assertIn("LC_ALL=C", LiveHost().run(["env"]).stdout.splitlines())

    def test_missing_tool_is_absent(self):
        with self.assertRaises(Absent):
            LiveHost().run(["finsec-no-such-tool"])


class OfflineHostTests(TreeCase):
    def host(self, modes_preserved=True) -> OfflineHost:
        return OfflineHost(str(self.root), modes_preserved)

    def test_reads_and_lists_under_the_root(self):
        self.write("/etc/ssh/sshd_config", "Port 22\n")
        host = self.host()
        self.assertEqual(host.read("/etc/ssh/sshd_config"), "Port 22\n")
        self.assertEqual(host.listdir("/etc"), ["ssh"])
        self.assertTrue(exists(host, "/etc/ssh/sshd_config"))
        self.assertFalse(exists(host, "/etc/ssh/missing"))
        with self.assertRaises(Absent):
            host.read("/etc/shadow")

    def test_absolute_link_stays_inside_the_root(self):
        self.write("/usr/lib/os-release", "inside\n")
        self.write("/etc/placeholder")
        (self.root / "etc/os-release").symlink_to("/usr/lib/os-release")
        (self.root / "etc/hosts").symlink_to("/etc/hosts.real")
        host = self.host()
        self.assertEqual(host.read("/etc/os-release"), "inside\n")
        with self.assertRaises(Absent):
            host.read("/etc/hosts")

    def test_relative_link_cannot_climb_out_of_the_root(self):
        self.write("/secret", "outside\n")
        self.write("/image/etc/sysctl.conf", "inside\n")
        (self.root / "image/etc/sysctl.d").mkdir()
        (self.root / "image/etc/sysctl.d/99-sysctl.conf").symlink_to("../sysctl.conf")
        (self.root / "image/etc/escape").symlink_to("../../../secret")
        host = OfflineHost(str(self.root / "image"), modes_preserved=True)
        self.assertEqual(host.read("/etc/sysctl.d/99-sysctl.conf"), "inside\n")
        for path in ("/etc/escape", "/../secret"):
            with self.subTest(path=path), self.assertRaises(Absent):
                host.read(path)

    def test_link_loop_is_unavailable(self):
        (self.root / "etc").mkdir()
        (self.root / "etc/a").symlink_to("b")
        (self.root / "etc/b").symlink_to("a")
        with self.assertRaises(Unavailable):
            self.host().read("/etc/a")

    def test_special_files_are_not_opened(self):
        (self.root / "etc").mkdir()
        os.mkfifo(self.root / "etc/pipe")
        with self.assertRaises(Unavailable) as caught:
            self.host().read("/etc/pipe")
        self.assertIn("not a regular file", str(caught.exception))
        self.assertEqual(OfflineHost("/", modes_preserved=True).read(os.devnull), "")

    def test_unit_masked_by_a_link_to_dev_null_is_not_enabled(self):
        self.write("/etc/systemd/system/multi-user.target.wants/auditd.service")
        unit = self.root / "etc/systemd/system/auditd.service"
        unit.symlink_to("/dev/null")
        self.assertEqual(status("SYS-004", self.host()), "fail")
        unit.unlink()
        unit.write_text("[Service]\n", encoding="utf-8")
        self.assertEqual(status("SYS-004", self.host()), "pass")

    def test_commands_are_never_run(self):
        with self.assertRaises(Unavailable):
            self.host().run(["echo", "x"])

    def test_modes_are_refused_when_the_extraction_lost_them(self):
        self.write("/etc/passwd").chmod(0o644)
        with self.assertRaises(Unavailable) as caught:
            self.host(modes_preserved=False).stat("/etc/passwd")
        self.assertIn("not preserved", str(caught.exception))
        self.assertEqual(stat.S_IMODE(self.host().stat("/etc/passwd").mode), 0o644)

    def test_stat_does_not_follow_a_final_link_when_asked(self):
        self.write("/etc/target")
        (self.root / "etc/link").symlink_to("/etc/target")
        host = self.host()
        self.assertTrue(stat.S_ISLNK(host.stat("/etc/link", follow=False).mode))
        self.assertTrue(stat.S_ISREG(host.stat("/etc/link").mode))

    def test_factory_trusts_modes_only_when_etc_belongs_to_root(self):
        with self.assertRaises(Invalid):
            offline(str(self.root))
        self.write("/etc/passwd")
        self.assertEqual(offline(str(self.root)).modes_preserved, os.geteuid() == 0)
