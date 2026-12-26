import unittest

from finsec.auditors.model import FAIL, PASS, UNKNOWN
from tests.test_auditors_host import FakeHost, finding, status

PARTS = "/etc/apt/apt.conf.d"
ENABLED = 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n'
DISABLED = 'APT::Periodic::Unattended-Upgrade "0";\n'
TOOL = "/usr/bin/unattended-upgrade"
TIMER = "systemctl is-active apt-daily-upgrade.timer"
LISTS_TIMER = "systemctl is-active apt-daily.timer"
UPGRADE_ONLY = 'APT::Periodic::Unattended-Upgrade "1";\n'
NO_SYSTEMD = (1, "", "System has not been booted with systemd as init system (PID 1). Can't operate.\n")
WANTS = "/etc/systemd/system/multi-user.target.wants"
TIME_QUERY = ("systemctl is-active systemd-timesyncd.service chronyd.service chrony.service ntpd.service "
              "ntp.service ntpsec.service openntpd.service")
SELINUX = "/sys/fs/selinux/enforce"
APPARMOR = "/sys/module/apparmor/parameters/enabled"
PROFILES = "/sys/kernel/security/apparmor/profiles"
RANDOMISE = "/proc/sys/kernel/randomize_va_space"
DUMPABLE = "/proc/sys/fs/suid_dumpable"

UPDATES = [
    ("enabled and scheduled", {f"{PARTS}/20auto-upgrades": ENABLED, TOOL: ""}, {TIMER: "active\n"}, PASS),
    ("later file disables", {f"{PARTS}/20auto-upgrades": ENABLED, f"{PARTS}/99local": DISABLED, TOOL: ""},
     {TIMER: "active\n"}, FAIL),
    ("main file disables", {f"{PARTS}/20auto-upgrades": ENABLED, "/etc/apt/apt.conf": DISABLED, TOOL: ""},
     {TIMER: "active\n"}, FAIL),
    ("backup file is ignored", {f"{PARTS}/20auto-upgrades": ENABLED, f"{PARTS}/99local.dpkg-old": DISABLED, TOOL: ""},
     {TIMER: "active\n"}, PASS),
    ("commented setting", {f"{PARTS}/20auto-upgrades": "// " + ENABLED.splitlines()[1] + "\n", TOOL: ""},
     {TIMER: "active\n"}, FAIL),
    ("block comment", {f"{PARTS}/20auto-upgrades": "/* " + ENABLED + " */\n", TOOL: ""}, {TIMER: "active\n"}, FAIL),
    ("two settings on one line", {f"{PARTS}/20auto-upgrades": ENABLED.replace("\n", " "), TOOL: ""},
     {TIMER: "active\n"}, PASS),
    ("package lists never refreshed", {f"{PARTS}/20auto-upgrades": UPGRADE_ONLY, TOOL: ""}, {TIMER: "active\n"},
     FAIL),
    ("package lists refresh off",
     {f"{PARTS}/20auto-upgrades": ENABLED + 'APT::Periodic::Update-Package-Lists "0";\n', TOOL: ""},
     {TIMER: "active\n"}, FAIL),
    ("periodic tasks switched off",
     {f"{PARTS}/20auto-upgrades": ENABLED + 'APT::Periodic::Enable "0";\n', TOOL: ""}, {TIMER: "active\n"}, FAIL),
    ("other case and no quotes",
     {f"{PARTS}/20auto-upgrades": ENABLED, f"{PARTS}/99local": "apt::periodic::enable 0;\n", TOOL: ""},
     {TIMER: "active\n"}, FAIL),
    ("dotted conf name is read",
     {f"{PARTS}/20auto-upgrades": ENABLED, f"{PARTS}/99.local.conf": DISABLED, TOOL: ""}, {TIMER: "active\n"}, FAIL),
    ("nested syntax in lower case",
     {f"{PARTS}/20auto-upgrades": ENABLED, f"{PARTS}/99local": 'apt::periodic { Enable "0"; };\n', TOOL: ""},
     {TIMER: "active\n"}, UNKNOWN),
    ("package missing", {f"{PARTS}/20auto-upgrades": ENABLED, "/usr/bin/apt": ""}, {TIMER: "active\n"}, FAIL),
    ("tree without usr", {f"{PARTS}/20auto-upgrades": ENABLED}, {TIMER: "active\n"}, UNKNOWN),
    ("timer stopped", {f"{PARTS}/20auto-upgrades": ENABLED, TOOL: ""}, {TIMER: (3, "inactive\n", "")}, FAIL),
    ("no service manager", {f"{PARTS}/20auto-upgrades": ENABLED, TOOL: ""}, {TIMER: NO_SYSTEMD}, UNKNOWN),
    ("not a Debian system", {"/etc/dnf/automatic.conf": "apply_updates = yes\n"}, {}, UNKNOWN),
    ("nested syntax", {f"{PARTS}/20auto-upgrades": 'APT::Periodic {\n  Unattended-Upgrade "1";\n};\n', TOOL: ""},
     {TIMER: "active\n"}, UNKNOWN),
]
ACCESS_CONTROL = [
    ("SELinux enforcing", {SELINUX: "1"}, [], PASS),
    ("SELinux permissive", {SELINUX: "0"}, [], FAIL),
    ("AppArmor enforcing", {APPARMOR: "Y\n", PROFILES: "/usr/sbin/sshd (enforce)\n/usr/bin/man (complain)\n"}, [],
     PASS),
    ("AppArmor without enforced profile", {APPARMOR: "Y\n", PROFILES: "/usr/bin/man (complain)\n"}, [], FAIL),
    ("AppArmor disabled", {APPARMOR: "N\n"}, [], FAIL),
    ("no module", {"/sys/module/ext4/initstate": "live\n"}, [], FAIL),
    ("sysfs not mounted", {}, [], UNKNOWN),
    ("AppArmor profiles need root", {APPARMOR: "Y\n", PROFILES: ""}, [PROFILES], UNKNOWN),
    ("AppArmor without securityfs", {APPARMOR: "Y\n"}, [], UNKNOWN),
]
SELINUX_FILES = [
    ("# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n", PASS),
    ("SELINUX=permissive\n", FAIL),
    ("SELINUX=disabled\n", UNKNOWN),
    (None, UNKNOWN),
]


def offline(files: dict) -> FakeHost:
    return FakeHost(files, live=False)


class AutomaticUpdateTests(unittest.TestCase):
    def test_running_host(self):
        for name, files, commands, expected in UPDATES:
            with self.subTest(case=name):
                both = {LISTS_TIMER: "active\n", **commands}
                self.assertEqual(status("SYS-001", FakeHost(files, commands=both)), expected)

    def test_stopped_list_refresh_timer_fails(self):
        files = {f"{PARTS}/20auto-upgrades": ENABLED, TOOL: ""}
        commands = {TIMER: "active\n", LISTS_TIMER: (3, "inactive\n", "")}
        self.assertEqual(status("SYS-001", FakeHost(files, commands=commands)), FAIL)

    def test_offline_root_reads_the_enabled_timer(self):
        files = {f"{PARTS}/20auto-upgrades": ENABLED, TOOL: "", f"{WANTS}/ssh.service": ""}
        self.assertEqual(status("SYS-001", offline(files)), FAIL)
        files["/etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer"] = ""
        self.assertEqual(status("SYS-001", offline(files)), FAIL)
        files["/etc/systemd/system/timers.target.wants/apt-daily.timer"] = ""
        self.assertEqual(status("SYS-001", offline(files)), PASS)

    def test_unreadable_configuration_is_unknown(self):
        path = f"{PARTS}/20auto-upgrades"
        self.assertEqual(status("SYS-001", FakeHost({path: ENABLED, TOOL: ""}, denied=[path])), UNKNOWN)


class ServiceTests(unittest.TestCase):
    def test_audit_daemon_on_a_running_host(self):
        query = "systemctl is-active auditd.service"
        cases = [({query: "active\n"}, PASS), ({query: (3, "inactive\n", "")}, FAIL),
                 ({query: (3, "failed\n", "")}, FAIL), ({query: NO_SYSTEMD}, UNKNOWN), ({}, UNKNOWN)]
        for commands, expected in cases:
            with self.subTest(commands=commands):
                self.assertEqual(status("SYS-004", FakeHost(commands=commands)), expected)

    def test_audit_daemon_in_an_offline_root(self):
        self.assertEqual(status("SYS-004", offline({f"{WANTS}/auditd.service": ""})), PASS)
        self.assertEqual(status("SYS-004", offline({f"{WANTS}/ssh.service": ""})), FAIL)
        self.assertEqual(status("SYS-004", offline({"/etc/init.d/auditd": ""})), UNKNOWN)

    def test_masked_unit_with_a_wants_link_is_not_enabled(self):
        files = {f"{WANTS}/auditd.service": "", "/etc/systemd/system/auditd.service": ""}
        self.assertEqual(status("SYS-004", offline(files)), FAIL)
        files["/etc/systemd/system/auditd.service"] = "[Service]\n"
        self.assertEqual(status("SYS-004", offline(files)), PASS)

    def test_any_time_service_is_enough(self):
        answers = "inactive\ninactive\nactive\ninactive\ninactive\ninactive\ninactive\n"
        self.assertEqual(status("SYS-005", FakeHost(commands={TIME_QUERY: (3, answers, "")})), PASS)
        self.assertEqual(status("SYS-005", FakeHost(commands={TIME_QUERY: (3, "inactive\n" * 7, "")})), FAIL)
        self.assertEqual(status("SYS-005", FakeHost(commands={TIME_QUERY: NO_SYSTEMD})), UNKNOWN)

    def test_time_service_enabled_in_an_offline_root(self):
        unit = "/etc/systemd/system/sysinit.target.wants/systemd-timesyncd.service"
        self.assertEqual(status("SYS-005", offline({unit: ""})), PASS)
        self.assertEqual(status("SYS-005", offline({f"{WANTS}/ssh.service": ""})), FAIL)


class KernelProtectionTests(unittest.TestCase):
    def test_access_control_on_a_running_host(self):
        for name, files, denied, expected in ACCESS_CONTROL:
            with self.subTest(case=name):
                self.assertEqual(status("SYS-006", FakeHost(files, denied=denied)), expected)

    def test_access_control_in_an_offline_root(self):
        for text, expected in SELINUX_FILES:
            files = {} if text is None else {"/etc/selinux/config": text}
            with self.subTest(text=text):
                self.assertEqual(status("SYS-006", offline(files)), expected)

    def test_address_space_randomisation(self):
        self.assertEqual(status("SYS-007", FakeHost({RANDOMISE: "2\n"})), PASS)
        self.assertEqual(status("SYS-007", FakeHost({RANDOMISE: "1\n"})), FAIL)
        self.assertEqual(status("SYS-007", FakeHost()), UNKNOWN)
        configured = offline({"/etc/sysctl.d/10-aslr.conf": "kernel.randomize_va_space = 0\n"})
        self.assertEqual(status("SYS-007", configured), FAIL)

    def test_core_dumps_of_setuid_programs(self):
        self.assertEqual(status("SYS-008", FakeHost({DUMPABLE: "0\n"})), PASS)
        result = finding("SYS-008", FakeHost({DUMPABLE: "2\n"}))
        self.assertEqual(result.status, FAIL)
        self.assertIn("fs.suid_dumpable = 2", result.details)
        self.assertEqual(status("SYS-008", FakeHost({DUMPABLE: "0\n"}, denied=[DUMPABLE])), UNKNOWN)
