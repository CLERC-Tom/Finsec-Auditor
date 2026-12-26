import unittest

from finsec.auditors.model import FAIL, PASS, UNKNOWN
from tests.test_auditors_host import FakeHost, finding, status

PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "alice:x:1000:1000::/home/alice:/bin/bash\n")
SHADOW = "root:$y$j9T$salt$hash:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nalice:!:19000:0:99999:7:::\n"
DEFS = "/etc/login.defs"
QUALITY = "/etc/security/pwquality.conf"
COMMON = "/etc/pam.d/common-password"
PAM = "password requisite pam_pwquality.so retry=3\n"
SUDOERS = "/etc/sudoers"
BASE_RULES = "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n"

LOGIN_DEFS = [
    ("ACC-002", "PASS_MAX_DAYS\t365\n", PASS),
    ("ACC-002", "# PASS_MAX_DAYS 99999\nPASS_MAX_DAYS 90\n", PASS),
    ("ACC-002", "PASS_MAX_DAYS 99999\n", FAIL),
    ("ACC-002", "PASS_MAX_DAYS -1\n", FAIL),
    ("ACC-002", "PASS_MAX_DAYS 30\nPASS_MAX_DAYS 400\n", FAIL),
    ("ACC-002", "UMASK 022\n", FAIL),
    ("ACC-002", "PASS_MAX_DAYS never\n", UNKNOWN),
    ("ACC-003", "ENCRYPT_METHOD SHA512\n", PASS),
    ("ACC-003", "ENCRYPT_METHOD yescrypt\n", PASS),
    ("ACC-003", "ENCRYPT_METHOD MD5\n", FAIL),
    ("ACC-003", "ENCRYPT_METHOD DES\n", FAIL),
    ("ACC-003", "#ENCRYPT_METHOD SHA512\n", UNKNOWN),
    ("ACC-003", "ENCRYPT_METHOD ROT13\n", UNKNOWN),
]
LENGTHS = [
    ("configured length", {COMMON: PAM, QUALITY: "# minlen = 8\nminlen = 14\n"}, PASS),
    ("short configured length", {COMMON: PAM, QUALITY: "minlen = 8\n"}, FAIL),
    ("main file overrides a longer drop-in", {COMMON: PAM, QUALITY: "minlen = 8\n",
                                              f"{QUALITY}.d/50-long.conf": "minlen=16\n"}, FAIL),
    ("main file overrides a shorter drop-in", {COMMON: PAM, QUALITY: "minlen = 16\n",
                                               f"{QUALITY}.d/50-short.conf": "minlen=8\n"}, PASS),
    ("advisory in the file", {COMMON: PAM, QUALITY: "minlen = 14\nenforcing = 0\n"}, FAIL),
    ("advisory argument", {COMMON: "password requisite pam_pwquality.so enforcing=0 minlen=16\n"}, FAIL),
    ("enforcing kept on", {COMMON: PAM, QUALITY: "minlen = 14\nenforcing = 1\n"}, PASS),
    ("length without equals sign", {COMMON: PAM, QUALITY: "minlen = 14\nminlen 8\n"}, UNKNOWN),
    ("module argument overrides the file", {COMMON: "password requisite pam_pwquality.so minlen=8\n",
                                            QUALITY: "minlen = 14\n"}, FAIL),
    ("weakest stack decides", {"/etc/pam.d/system-auth": "password requisite pam_pwquality.so minlen=16\n",
                               "/etc/pam.d/password-auth": PAM, QUALITY: "minlen = 12\n"}, FAIL),
    ("library default", {COMMON: PAM}, FAIL),
    ("module absent from the stack", {COMMON: "password [success=1] pam_unix.so yescrypt\n", QUALITY: "minlen = 14\n"},
     UNKNOWN),
    ("module commented out", {COMMON: "# " + PAM, QUALITY: "minlen = 14\n"}, UNKNOWN),
    ("length that is not a number", {COMMON: PAM, QUALITY: "minlen = long\n"}, UNKNOWN),
]
SUDO = [
    ("plain rules", {SUDOERS: BASE_RULES}, PASS),
    ("commented example", {SUDOERS: BASE_RULES + "# %wheel ALL=(ALL) NOPASSWD: ALL\n"}, PASS),
    ("no sudo", {}, UNKNOWN),
    ("tag in the main file", {SUDOERS: BASE_RULES + "deploy ALL=(ALL) NOPASSWD: /usr/bin/systemctl\n"}, FAIL),
    ("tag split over two lines", {SUDOERS: BASE_RULES + "deploy ALL=(ALL) \\\n  NOPASSWD: ALL\n"}, FAIL),
    ("authentication disabled by default", {SUDOERS: BASE_RULES + "Defaults:deploy !authenticate\n"}, FAIL),
    ("tag in an included directory", {SUDOERS: BASE_RULES + "@includedir /etc/sudoers.d\n",
                                      "/etc/sudoers.d/90-cloud-init-users": "ubuntu ALL=(ALL) NOPASSWD:ALL\n"}, FAIL),
    ("old include syntax and relative path", {SUDOERS: BASE_RULES + "#include extra\n",
                                              "/etc/extra": "ubuntu ALL=(ALL) NOPASSWD:ALL\n"}, FAIL),
    ("directory not included", {SUDOERS: BASE_RULES, "/etc/sudoers.d/weak": "ubuntu ALL=(ALL) NOPASSWD:ALL\n"}, PASS),
    ("ignored file names", {SUDOERS: BASE_RULES + "#includedir /etc/sudoers.d\n",
                            "/etc/sudoers.d/weak.bak": "ubuntu ALL=(ALL) NOPASSWD:ALL\n",
                            "/etc/sudoers.d/weak~": "ubuntu ALL=(ALL) NOPASSWD:ALL\n"}, PASS),
    ("host specific include", {SUDOERS: "@include /etc/sudoers.%h\n"}, UNKNOWN),
]


def accounts(passwd: str = PASSWD, shadow: str = SHADOW, **options) -> FakeHost:
    return FakeHost({"/etc/passwd": passwd, "/etc/shadow": shadow}, **options)


class LocalAccountTests(unittest.TestCase):
    def test_locked_and_hashed_accounts_pass(self):
        self.assertEqual(status("SYS-003", accounts()), PASS)

    def test_empty_field_in_either_file_fails_and_names_the_account(self):
        in_shadow = finding("SYS-003", accounts(shadow=SHADOW + "guest::19000:0:99999:7:::\n"))
        self.assertEqual(in_shadow.status, FAIL)
        self.assertIn("guest", in_shadow.details)
        in_passwd = finding("SYS-003", accounts(passwd=PASSWD + "kiosk::1001:1001::/home/kiosk:/bin/sh\n"))
        self.assertEqual(in_passwd.status, FAIL)
        self.assertIn("kiosk", in_passwd.details)

    def test_unreadable_or_missing_shadow_is_unknown(self):
        self.assertEqual(status("SYS-003", accounts(denied=["/etc/shadow"])), UNKNOWN)
        self.assertEqual(status("SYS-003", FakeHost({"/etc/passwd": PASSWD})), UNKNOWN)
        self.assertEqual(status("SYS-003", accounts(shadow="")), UNKNOWN)

    def test_only_root_has_uid_zero(self):
        self.assertEqual(status("ACC-001", accounts()), PASS)
        result = finding("ACC-001", accounts(passwd=PASSWD + "toor:x:0:0::/root:/bin/sh\n"))
        self.assertEqual(result.status, FAIL)
        self.assertIn("toor", result.details)
        self.assertNotIn("alice", result.details)

    def test_missing_or_empty_passwd_is_unknown(self):
        self.assertEqual(status("ACC-001", FakeHost()), UNKNOWN)
        self.assertEqual(status("ACC-001", accounts(passwd="\n")), UNKNOWN)


class PasswordPolicyTests(unittest.TestCase):
    def test_login_defs(self):
        for check_id, text, expected in LOGIN_DEFS:
            with self.subTest(check=check_id, text=text):
                self.assertEqual(status(check_id, FakeHost({DEFS: text})), expected)

    def test_missing_or_unreadable_login_defs_is_unknown(self):
        for check_id in ("ACC-002", "ACC-003"):
            with self.subTest(check=check_id):
                self.assertEqual(status(check_id, FakeHost()), UNKNOWN)
                self.assertEqual(status(check_id, FakeHost({DEFS: ""}, denied=[DEFS])), UNKNOWN)

    def test_pam_unix_hashing_takes_precedence(self):
        line = "password [success=1 default=ignore] pam_unix.so obscure "
        cases = [("md5", "SHA512", FAIL), ("bigcrypt", "SHA512", FAIL), ("yescrypt", "MD5", PASS),
                 ("sha512", "MD5", PASS), ("", "MD5", FAIL), ("", "SHA512", PASS), ("# md5", "SHA512", PASS)]
        for option, method, expected in cases:
            with self.subTest(option=option, method=method):
                files = {COMMON: f"auth required pam_unix.so md5\n{line}{option}\n",
                         DEFS: f"ENCRYPT_METHOD {method}\n"}
                self.assertEqual(status("ACC-003", FakeHost(files)), expected)

    def test_minimum_length(self):
        for name, files, expected in LENGTHS:
            with self.subTest(case=name):
                self.assertEqual(status("ACC-004", FakeHost(files)), expected)

    def test_unreadable_pam_file_is_unknown(self):
        self.assertEqual(status("ACC-004", FakeHost({COMMON: PAM, QUALITY: "minlen = 14\n"}, denied=[COMMON])), UNKNOWN)


class SudoTests(unittest.TestCase):
    def test_rules(self):
        for name, files, expected in SUDO:
            with self.subTest(case=name):
                self.assertEqual(status("ACC-005", FakeHost(files)), expected)

    def test_failure_names_the_file_and_line(self):
        files = {SUDOERS: BASE_RULES + "@includedir /etc/sudoers.d\n",
                 "/etc/sudoers.d/deploy": "# deployment account\ndeploy ALL=(ALL) NOPASSWD: ALL # temporary\n"}
        result = finding("ACC-005", FakeHost(files))
        self.assertEqual(result.details, "/etc/sudoers.d/deploy:2: deploy ALL=(ALL) NOPASSWD: ALL")

    def test_unreadable_sudoers_is_unknown(self):
        self.assertEqual(status("ACC-005", FakeHost({SUDOERS: BASE_RULES}, denied=[SUDOERS])), UNKNOWN)
        included = {SUDOERS: "@includedir /etc/sudoers.d\n", "/etc/sudoers.d/private": ""}
        self.assertEqual(status("ACC-005", FakeHost(included, denied=["/etc/sudoers.d/private"])), UNKNOWN)
