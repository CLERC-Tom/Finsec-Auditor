import unittest

from finsec.auditors import sysctl
from finsec.auditors.host import Unavailable
from finsec.auditors.model import FAIL, PASS, UNKNOWN
from tests.test_auditors_host import FakeHost, finding, status

HARDENED = {
    "net.ipv4.ip_forward": "0", "net.ipv6.conf.all.forwarding": "0",
    "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_redirects": "0", "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.default.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0", "net.ipv6.conf.all.accept_source_route": "0",
    "net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.default.rp_filter": "1",
    "net.ipv4.tcp_syncookies": "1", "net.ipv4.conf.all.log_martians": "1",
}
WEAKENED = [
    ("NET-001", "net.ipv4.ip_forward", "1"),
    ("NET-001", "net.ipv6.conf.all.forwarding", "1"),
    ("NET-002", "net.ipv4.conf.default.accept_redirects", "1"),
    ("NET-002", "net.ipv6.conf.all.accept_redirects", "1"),
    ("NET-002", "net.ipv4.conf.all.send_redirects", "1"),
    ("NET-003", "net.ipv4.conf.all.accept_source_route", "1"),
    ("NET-003", "net.ipv6.conf.all.accept_source_route", "1"),
    ("NET-004", "net.ipv4.conf.all.rp_filter", "0"),
    ("NET-004", "net.ipv4.conf.all.rp_filter", "2"),
    ("NET-004", "net.ipv4.conf.default.rp_filter", "2"),
    ("NET-005", "net.ipv4.tcp_syncookies", "0"),
    ("NET-006", "net.ipv4.conf.all.log_martians", "0"),
]
KERNEL_IDS = ["NET-001", "NET-002", "NET-003", "NET-004", "NET-005", "NET-006"]
ETC = "/etc/sysctl.d"
USR = "/usr/lib/sysctl.d"
NFT_DROP = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
NFT_RULES = ("table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n"
             "\t\ttcp dport 22 accept\n\t\tdrop\n\t}\n}\n")
NFT_EMPTY = ("table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n"
             "\tchain NAT {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t\tcounter\n\t}\n}\n")
NOT_ROOT = (1, "", "ERROR: You need to be root to run this script\n")
FIREWALLS = [
    ("ufw active", {"ufw status": "Status: active\n\nTo  Action  From\n"}, PASS),
    ("ufw inactive and empty iptables", {"ufw status": "Status: inactive\n", "iptables -S INPUT": "-P INPUT ACCEPT\n"},
     FAIL),
    ("firewalld running", {"firewall-cmd --state": "running\n"}, PASS),
    ("firewalld stopped and empty nftables", {"firewall-cmd --state": (252, "", "not running\n"),
                                              "nft list ruleset": ""}, FAIL),
    ("iptables drop policy", {"iptables -S INPUT": "-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n",
                              "ip6tables -S INPUT": "-P INPUT DROP\n"}, PASS),
    ("iptables drop on IPv4 only", {"iptables -S INPUT": "-P INPUT DROP\n",
                                    "ip6tables -S INPUT": "-P INPUT ACCEPT\n"}, UNKNOWN),
    ("iptables drop without ip6tables", {"iptables -S INPUT": "-P INPUT DROP\n"}, UNKNOWN),
    ("nftables drop on ip only", {"nft list ruleset": NFT_DROP.replace("inet", "ip")}, UNKNOWN),
    ("nftables drop on ip6 only", {"nft list ruleset": NFT_DROP.replace("inet", "ip6")}, UNKNOWN),
    ("nftables drop on ip and ip6",
     {"nft list ruleset": NFT_DROP.replace("inet", "ip") + NFT_DROP.replace("inet", "ip6")}, PASS),
    ("iptables accept policy with rules", {"iptables -S INPUT": "-P INPUT ACCEPT\n-A INPUT -j REJECT\n"}, UNKNOWN),
    ("nftables drop policy", {"nft list ruleset": NFT_DROP, "iptables -S INPUT": "-P INPUT ACCEPT\n"}, PASS),
    ("nftables accept policy with rules", {"nft list ruleset": NFT_RULES}, UNKNOWN),
    ("nftables empty input chain", {"nft list ruleset": NFT_EMPTY, "iptables -S INPUT": "-P INPUT ACCEPT\n"}, FAIL),
    ("nftables drop policy outside IPv4", {"nft list ruleset": NFT_DROP.replace("inet", "arp")}, FAIL),
    ("no tool installed", {}, UNKNOWN),
    ("not root", {"ufw status": NOT_ROOT, "iptables -S INPUT": (4, "", "Permission denied (you must be root)\n"),
                  "nft list ruleset": (1, "", "Operation not permitted\n")}, UNKNOWN),
    ("one kernel view unreadable", {"iptables -S INPUT": "-P INPUT ACCEPT\n",
                                    "nft list ruleset": (1, "", "Operation not permitted\n")}, UNKNOWN),
]


def kernel(values: dict) -> FakeHost:
    return FakeHost({"/proc/sys/" + key.replace(".", "/"): value + "\n" for key, value in values.items()})


def configuration(files: dict) -> FakeHost:
    return FakeHost(files, live=False)


class RunningKernelTests(unittest.TestCase):
    def test_hardened_kernel_passes(self):
        for check_id in KERNEL_IDS:
            with self.subTest(check=check_id):
                self.assertEqual(status(check_id, kernel(HARDENED)), PASS)

    def test_one_weak_parameter_fails_and_is_named(self):
        for check_id, key, value in WEAKENED:
            with self.subTest(check=check_id, key=key, value=value):
                result = finding(check_id, kernel({**HARDENED, key: value}))
                self.assertEqual(result.status, FAIL)
                self.assertIn(f"{key} = {value} (running kernel)", result.details)

    def test_unreadable_parameter_is_unknown(self):
        for check_id in KERNEL_IDS:
            with self.subTest(check=check_id):
                self.assertEqual(status(check_id, FakeHost()), UNKNOWN)

    def test_missing_ipv6_parameters_are_skipped_when_ipv6_is_disabled(self):
        without_ipv6 = {key: value for key, value in HARDENED.items() if not key.startswith("net.ipv6.")}
        for check_id in ("NET-001", "NET-002", "NET-003"):
            with self.subTest(check=check_id):
                result = finding(check_id, kernel(without_ipv6))
                self.assertEqual(result.status, PASS)
                self.assertIn("IPv6 is disabled", result.details)

    def test_accepted_alternatives(self):
        relaxed = {**HARDENED, "net.ipv4.conf.default.rp_filter": "0"}
        self.assertEqual(status("NET-004", kernel(relaxed)), PASS)
        self.assertEqual(status("NET-005", kernel({**HARDENED, "net.ipv4.tcp_syncookies": "2"})), PASS)
        self.assertEqual(status("NET-003", kernel({**HARDENED, "net.ipv6.conf.all.accept_source_route": "-1"})), PASS)


class OfflineConfigurationTests(unittest.TestCase):
    def value(self, files: dict, key: str = "net.ipv4.ip_forward") -> str:
        return sysctl.configured(configuration(files), key).value

    def test_configured_value_decides_and_names_its_file(self):
        files = {f"{ETC}/60-net.conf": "# routing\nnet.ipv4.ip_forward = 0\nnet/ipv6/conf/all/forwarding=0\n"}
        result = finding("NET-001", configuration(files))
        self.assertEqual(result.status, PASS)
        self.assertIn(f"{ETC}/60-net.conf:2, not the running kernel", result.details)
        files[f"{ETC}/90-router.conf"] = "net.ipv4.ip_forward=1\n"
        self.assertEqual(status("NET-001", configuration(files)), FAIL)

    def test_unset_parameter_is_unknown_offline(self):
        result = finding("NET-005", configuration({f"{ETC}/60-net.conf": "net.ipv4.ip_forward = 0\n"}))
        self.assertEqual(result.status, UNKNOWN)
        self.assertIn("not set", result.details)

    def test_later_file_name_wins_across_directories(self):
        files = {f"{USR}/50-default.conf": "net.ipv4.ip_forward = 1\n",
                 f"{ETC}/10-early.conf": "net.ipv4.ip_forward = 0\n"}
        self.assertEqual(self.value(files), "1")

    def test_file_in_etc_replaces_the_same_name_elsewhere(self):
        files = {f"{USR}/50-default.conf": "net.ipv4.ip_forward = 1\n", f"{ETC}/50-default.conf": "# emptied\n"}
        with self.assertRaises(Unavailable):
            self.value(files)

    def test_main_file_alone_is_unknown_because_loaders_differ(self):
        files = {"/etc/sysctl.conf": "net.ipv4.ip_forward = 0\n", f"{ETC}/README": ""}
        with self.assertRaises(Unavailable) as caught:
            self.value(files)
        self.assertIn("systemd-sysctl", str(caught.exception))
        files[f"{ETC}/99-sysctl.conf"] = files["/etc/sysctl.conf"]
        self.assertEqual(self.value(files), "0")

    def test_main_file_conflicting_with_a_later_drop_in_is_unknown(self):
        files = {"/etc/sysctl.conf": "net.ipv4.ip_forward = 0\n", f"{ETC}/99-sysctl.conf": "net.ipv4.ip_forward = 0\n",
                 f"{ETC}/local.conf": "net.ipv4.ip_forward = 1\n"}
        self.assertEqual(status("NET-001", configuration(files)), UNKNOWN)

    def test_glob_applies_unless_the_key_is_set_or_excluded(self):
        key = "net.ipv4.conf.all.rp_filter"
        glob = {f"{USR}/50-default.conf": "net.ipv4.conf.*.rp_filter = 2\n"}
        self.assertEqual(self.value(glob, key), "2")
        explicit = {**glob, f"{ETC}/10-strict.conf": f"{key} = 1\n"}
        self.assertEqual(self.value(explicit, key), "1")
        excluded = {f"{USR}/50-default.conf": f"net.ipv4.conf.*.rp_filter = 2\n-{key}\n"}
        with self.assertRaises(Unavailable):
            self.value(excluded, key)


class FirewallTests(unittest.TestCase):
    def test_running_host(self):
        for name, commands, expected in FIREWALLS:
            with self.subTest(case=name):
                self.assertEqual(status("FW-001", FakeHost(commands=commands)), expected)

    def test_offline_root(self):
        units = "/etc/systemd/system/multi-user.target.wants"
        cases = [
            ({"/etc/ufw/ufw.conf": "ENABLED=yes\nLOGLEVEL=low\n", f"{units}/ufw.service": ""}, PASS),
            ({"/etc/ufw/ufw.conf": "ENABLED=yes\n", f"{units}/ssh.service": ""}, UNKNOWN),
            ({"/etc/ufw/ufw.conf": "ENABLED=yes\n"}, UNKNOWN),
            ({"/etc/ufw/ufw.conf": "ENABLED=no\n", f"{units}/firewalld.service": ""}, PASS),
            ({"/etc/ufw/ufw.conf": "ENABLED=no\n", f"{units}/ssh.service": ""}, UNKNOWN),
            ({}, UNKNOWN),
        ]
        for files, expected in cases:
            with self.subTest(files=sorted(files)):
                self.assertEqual(status("FW-001", configuration(files)), expected)
