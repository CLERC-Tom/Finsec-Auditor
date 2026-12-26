import re

from finsec.auditors import sysctl, systemd
from finsec.auditors.host import Absent, Host, Unavailable, exists
from finsec.auditors.model import Check, Outcome, Severity, fails, passes

APT_PARTS = "/etc/apt/apt.conf.d"
APT_MAIN = "/etc/apt/apt.conf"
APT_COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*|^\s*#[^\n]*", re.DOTALL | re.MULTILINE)
PERIODIC = re.compile(r'APT::Periodic::(Unattended-Upgrade|Update-Package-Lists|Enable)\s+(?:"([^"]*)"|([^\s;"{}]+))',
                      re.IGNORECASE)
PART_NAME = re.compile(r"[A-Za-z0-9_-]+|[A-Za-z0-9_.-]+\.conf")
UPDATE_TIMERS = ("apt-daily.timer", "apt-daily-upgrade.timer")
AUDIT_UNITS = ("auditd.service",)
TIME_UNITS = ("systemd-timesyncd.service", "chronyd.service", "chrony.service", "ntpd.service", "ntp.service",
              "ntpsec.service", "openntpd.service")
PERSIST = "in a file under /etc/sysctl.d, then run sysctl --system."


def periodic_settings(host: Host) -> dict[str, str]:
    try:
        names = host.listdir(APT_PARTS)
    except Absent:
        raise Unavailable("no APT configuration: only unattended-upgrades on Debian based systems is evaluated, "
                          "check dnf-automatic or the equivalent by hand") from None
    settings = {}
    for path in [f"{APT_PARTS}/{name}" for name in names if PART_NAME.fullmatch(name)] + [APT_MAIN]:
        try:
            text = APT_COMMENT.sub("", host.read(path))
        except Absent:
            continue
        if re.search(r"Periodic\s*\{", text, re.IGNORECASE):
            raise Unavailable(f"{path} sets APT::Periodic in a nested block, which is not parsed")
        for key, quoted, bare in PERIODIC.findall(text):
            settings[key.lower()] = quoted or bare
    return settings


def automatic_updates(host: Host) -> Outcome:
    settings = periodic_settings(host)
    if "unattended-upgrade" not in host.listdir("/usr/bin"):
        return fails("unattended-upgrades is not installed")
    if settings.get("enable") == "0":
        return fails('APT::Periodic::Enable "0" switches every periodic task off')
    for key in ("Unattended-Upgrade", "Update-Package-Lists"):
        if settings.get(key.lower(), "") in ("", "0"):
            return fails(f"APT::Periodic::{key} is not enabled in {APT_PARTS}")
    return update_timers(host)


def update_timers(host: Host) -> Outcome:
    notes = []
    for timer in UPDATE_TIMERS:
        state = systemd.service_state(host, (timer,))
        if state not in systemd.RUNNING:
            return fails(f"{timer} is {state}, so the periodic upgrade is incomplete")
        notes.append(f"{timer} is {state}")
    return passes("APT periodic updates are enabled, " + ", ".join(notes))


def service(units: tuple[str, ...], label: str):
    def probe(host: Host) -> Outcome:
        state = systemd.service_state(host, units)
        if state in systemd.RUNNING:
            return passes(f"{label} is {state}")
        return fails(f"{label} is {state}")
    return probe


def apparmor(host: Host) -> Outcome:
    try:
        enabled = host.read("/sys/module/apparmor/parameters/enabled").strip()
    except Absent:
        if not exists(host, "/sys/module"):
            raise Unavailable("/sys is not mounted, so the kernel security modules cannot be read") from None
        return fails("neither SELinux nor AppArmor is loaded in the running kernel")
    if enabled != "Y":
        return fails("AppArmor is disabled and SELinux is not loaded")
    profiles = host.read("/sys/kernel/security/apparmor/profiles").splitlines()
    enforced = sum(1 for line in profiles if line.endswith("(enforce)"))
    if enforced:
        return passes(f"AppArmor confines {enforced} profiles in enforce mode")
    return fails("AppArmor is enabled but no profile is in enforce mode")


def configured_selinux(host: Host) -> Outcome:
    try:
        text = host.read("/etc/selinux/config")
    except Absent:
        raise Unavailable("no SELinux configuration, and whether AppArmor confines processes depends on the "
                          "running kernel, which is not read offline") from None
    modes = re.findall(r"^\s*SELINUX\s*=\s*(\S+)", text, re.MULTILINE)
    mode = modes[-1].lower() if modes else ""
    if mode == "enforcing":
        return passes("SELINUX=enforcing in /etc/selinux/config, the running kernel is not read offline")
    if mode == "permissive":
        return fails("SELINUX=permissive in /etc/selinux/config")
    raise Unavailable(f"SELINUX={mode or 'unset'} in /etc/selinux/config: AppArmor may be used instead, which "
                      "is not observable offline")


def access_control(host: Host) -> Outcome:
    if not host.live:
        return configured_selinux(host)
    try:
        enforcing = host.read("/sys/fs/selinux/enforce").strip()
    except Absent:
        return apparmor(host)
    if enforcing == "1":
        return passes("SELinux is enforcing")
    return fails("SELinux is loaded in permissive mode")


CHECKS = (
    Check("SYS-001", "Security updates are installed automatically", Severity.HIGH,
          "Without unattended upgrades a published vulnerability stays open until someone patches by hand. On "
          "Debian based systems the package must be installed, APT::Periodic::Update-Package-Lists and "
          "Unattended-Upgrade must be enabled, APT::Periodic::Enable must not be 0, and apt-daily.timer and "
          "apt-daily-upgrade.timer must run. Other distributions are reported as unknown.",
          "apt install unattended-upgrades, then dpkg-reconfigure --priority=low unattended-upgrades.",
          "DORA Art. 9(4)(f) | ISO/IEC 27001:2022 A.8.8 | CIS: software updates", automatic_updates),
    Check("SYS-004", "The audit daemon is running", Severity.MEDIUM,
          "auditd records system calls, logins and privilege changes in a trail that an attacker cannot rewrite "
          "from a user session. Offline, the check reads whether the unit is enabled at boot.",
          "Install auditd, then systemctl enable --now auditd.",
          "DORA Art. 10 | ISO/IEC 27001:2022 A.8.15 | CIS: system auditing with auditd",
          service(AUDIT_UNITS, "auditd")),
    Check("SYS-005", "Time synchronisation is active", Severity.MEDIUM,
          "Logs can only be correlated between systems when clocks agree. One of systemd-timesyncd, chrony, ntpd, "
          "NTPsec or OpenNTPD must run. A container uses the clock of its host: "
          "accept the finding there with a reason.",
          "systemctl enable --now systemd-timesyncd, or install and enable chrony.",
          "DORA Art. 10 | ISO/IEC 27001:2022 A.8.17 | CIS: time synchronisation",
          service(TIME_UNITS, "time synchronisation")),
    Check("SYS-006", "Mandatory access control is enforcing", Severity.HIGH,
          "SELinux or AppArmor confines a compromised service to what its policy allows. The check reads the "
          "running kernel: SELinux must be enforcing, or AppArmor must have profiles in enforce mode, which only "
          "root can list. Offline, only an SELinux configuration can be judged.",
          "Set SELINUX=enforcing in /etc/selinux/config and reboot, or enable AppArmor and run aa-enforce on the "
          "profiles.",
          "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.3 | CIS: mandatory access control", access_control),
    Check("SYS-007", "Address space layout randomisation is full", Severity.MEDIUM,
          "kernel.randomize_va_space = 2 randomises the stack, libraries and heap, which makes memory corruption "
          "harder to exploit. The kernel default is 2.",
          "Set kernel.randomize_va_space = 2 " + PERSIST,
          "DORA Art. 9(2) | ISO/IEC 27001:2022 A.8.9 | CIS: process hardening",
          sysctl.expect({"kernel.randomize_va_space": ("2",)})),
    Check("SYS-008", "Setuid programs do not dump core", Severity.MEDIUM,
          "A core dump of a privileged program can hold secrets. fs.suid_dumpable must be 0. The value 2 still "
          "dumps, readable by root only, and some distributions set it for their crash handler.",
          "Set fs.suid_dumpable = 0 " + PERSIST,
          "DORA Art. 9(2) | ISO/IEC 27001:2022 A.8.9 | CIS: process hardening",
          sysctl.expect({"fs.suid_dumpable": ("0",)})),
)
