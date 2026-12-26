from finsec.auditors import permissions, sshd_config
from finsec.auditors.host import Host, exists
from finsec.auditors.model import PASS, Check, Outcome, Severity, fails, passes, unknown

AUTHENTICATION = "DORA Art. 9(4)(d) | ISO/IEC 27001:2022 A.8.5 | CIS: SSH server configuration"
HARDENING = "DORA Art. 9(2) | ISO/IEC 27001:2022 A.8.9 | CIS: SSH server configuration"
ROOT_SAFE = ("no", "prohibit-password", "without-password", "forced-commands-only")
RELOAD = "Set it in sshd_config or in a drop-in that is read first, check with sshd -t, then reload sshd."
SINGLE_VALUED = ("PermitRootLogin", "PasswordAuthentication", "MaxAuthTries", "PermitEmptyPasswords",
                 "X11Forwarding", "ClientAliveInterval", "ClientAliveCountMax", "LoginGraceTime",
                 "HostbasedAuthentication")
SOCKET_DROP_INS = "/etc/systemd/system/ssh.socket.d"


def refused(value: str) -> bool:
    return value in ("no", "false")


def root_safe(value: str) -> bool:
    return value in ROOT_SAFE


def at_most_four(value: str) -> bool:
    return int(value) <= 4


def within_a_minute(value: str) -> bool:
    return 1 <= sshd_config.seconds(value) <= 60


def positive_duration(value: str) -> bool:
    return sshd_config.seconds(value) > 0


def origin(base: sshd_config.Setting | None) -> str:
    if base is None:
        return "not set, built-in default"
    if base.match:
        return f"under Match all at {base.source}, which overrides the global value"
    return base.source


def verdict(config: sshd_config.Config, keyword: str, default: str, compliant) -> Outcome:
    base, exceptions = sshd_config.effective(config, keyword)
    value = base.value if base else default
    if not compliant(value):
        return fails(f"{keyword} {value} ({origin(base)})")
    weaker = [setting for setting in exceptions if not compliant(setting.value)]
    if weaker:
        first = weaker[0]
        return unknown(f"{keyword} {first.value} under Match {first.match} at {first.source} applies to matching "
                       "connections only: review whether that exception is intended")
    return passes(f"{keyword} {value} ({origin(base)})")


def setting(keyword: str, default: str, compliant):
    def probe(host: Host) -> Outcome:
        config = sshd_config.load(host)
        try:
            return verdict(config, keyword, default, compliant)
        except ValueError:
            return unknown(f"{keyword} has a value that this check does not understand")
    return probe


def enabled_somewhere(config: sshd_config.Config, keyword: str, default: str) -> bool:
    base, exceptions = sshd_config.effective(config, keyword)
    values = [base.value if base else default] + [exception.value for exception in exceptions]
    return not all(refused(value) for value in values)


def password_login(host: Host) -> Outcome:
    result = setting("PasswordAuthentication", "yes", refused)(host)
    if result.status != PASS:
        return result
    config = sshd_config.load(host)
    pam = enabled_somewhere(config, "UsePAM", "no")
    if pam and enabled_somewhere(config, "KbdInteractiveAuthentication", "yes"):
        return unknown("UsePAM and KbdInteractiveAuthentication are both active, so PAM can still ask for a password "
                       "through keyboard interactive authentication")
    return result


def readable(host: Host) -> Outcome:
    config = sshd_config.load(host)
    return passes("read " + ", ".join(config.files))


def root_login(host: Host) -> Outcome:
    config = sshd_config.load(host)
    if sshd_config.effective(config, "PermitRootLogin")[0] is None:
        return unknown("PermitRootLogin is not set: the built-in default is prohibit-password since OpenSSH 7.0 "
                       "and yes before")
    return verdict(config, "PermitRootLogin", "", root_safe)


def port(host: Host) -> Outcome:
    config = sshd_config.load(host)
    try:
        ports = sorted(sshd_config.listening_ports(config))
    except ValueError:
        return unknown("Port or ListenAddress has a value that this check does not understand")
    listed = ", ".join(str(number) for number in ports)
    if 22 in ports:
        return fails(f"sshd listens on port {listed}")
    if exists(host, SOCKET_DROP_INS):
        return unknown(f"{SOCKET_DROP_INS} exists: a socket unit may decide the port instead of sshd_config")
    return passes(f"sshd listens on port {listed}")


def keepalive(host: Host) -> Outcome:
    config = sshd_config.load(host)
    limit = sshd_config.effective(config, "ClientAliveCountMax")[0]
    try:
        interval = verdict(config, "ClientAliveInterval", "0", positive_duration)
        count = int(limit.value) if limit else 3
    except ValueError:
        return unknown("ClientAliveInterval or ClientAliveCountMax has a value that this check does not understand")
    if interval.status != PASS:
        return interval
    if count == 0:
        return unknown("ClientAliveCountMax 0 ends the session at the first missed probe before OpenSSH 8.2 and "
                       "never ends it from 8.2 on")
    return passes(f"{interval.details}, ClientAliveCountMax {count}")


def private_files(host: Host) -> Outcome:
    config = sshd_config.load(host)
    issues = []
    for path in config.files:
        issues.extend(permissions.excess(path, host.stat(path), 0o600))
    if issues:
        return fails("; ".join(issues))
    return passes("checked " + ", ".join(config.files))


def shadowed(host: Host) -> Outcome:
    config = sshd_config.load(host)
    conflicts = []
    for keyword in SINGLE_VALUED:
        found = sshd_config.everywhere(config, keyword)
        for later in found[1:]:
            if later.value != found[0].value:
                conflicts.append(f"{keyword} {later.value} at {later.source} is ignored because "
                                 f"{found[0].value} at {found[0].source} is read first")
    if conflicts:
        return fails("; ".join(conflicts))
    return passes(f"no conflicting value in {len(config.files)} configuration files")


CHECKS = (
    Check("SSH-000", "The SSH server configuration can be read", Severity.MEDIUM,
          "Every SSH check reads /etc/ssh/sshd_config and the files it includes. When one of them cannot be read, "
          "or when OpenSSH is not installed, the SSH checks are unknown rather than guessed.",
          "Run the audit as root, or install the OpenSSH server if the host is meant to offer SSH.",
          HARDENING, readable),
    Check("SSH-001", "Root cannot log in over SSH with a password", Severity.CRITICAL,
          "A direct root login exposes the most privileged account to password guessing and hides who acted. "
          "PermitRootLogin must be no, prohibit-password or forced-commands-only. The built-in default changed in "
          "OpenSSH 7.0, so an unset value is reported as unknown.",
          "PermitRootLogin no. " + RELOAD,
          "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.2 | CIS: SSH server configuration", root_login),
    Check("SSH-002", "SSH password authentication is disabled", Severity.HIGH,
          "Passwords can be guessed online, keys cannot. The default is yes. With UsePAM yes and "
          "KbdInteractiveAuthentication yes (the upstream default, alias ChallengeResponseAuthentication), a "
          "password can still be asked, so the result is unknown. Debian and Ubuntu ship "
          "KbdInteractiveAuthentication no.",
          "PasswordAuthentication no and KbdInteractiveAuthentication no. " + RELOAD, AUTHENTICATION, password_login),
    Check("SSH-003", "SSH does not listen on port 22", Severity.LOW,
          "Moving away from port 22 only reduces the noise of automated scans, it is not a protection. Every Port "
          "and ListenAddress value counts. With systemd socket activation the socket unit decides the port, so "
          "the result is unknown instead of pass when /etc/systemd/system/ssh.socket.d exists.",
          "Port 2222 or another free port, then adapt the firewall. " + RELOAD,
          "DORA Art. 9(2) | ISO/IEC 27001:2022 A.8.20 | CIS: SSH server configuration", port),
    Check("SSH-004", "SSH allows at most 4 authentication attempts per connection", Severity.MEDIUM,
          "MaxAuthTries bounds the guesses made on one connection. The default is 6.",
          "MaxAuthTries 4. " + RELOAD, AUTHENTICATION, setting("MaxAuthTries", "6", at_most_four)),
    Check("SSH-005", "SSH refuses accounts with an empty password", Severity.HIGH,
          "With PermitEmptyPasswords yes an account without a password can log in without any credential. "
          "The default is no.",
          "PermitEmptyPasswords no. " + RELOAD, AUTHENTICATION, setting("PermitEmptyPasswords", "no", refused)),
    Check("SSH-006", "X11 forwarding over SSH is disabled", Severity.LOW,
          "X11 forwarding lets a compromised server reach the display of the client. The upstream default is no, "
          "but several distributions enable it in the shipped configuration.",
          "X11Forwarding no. " + RELOAD, HARDENING, setting("X11Forwarding", "no", refused)),
    Check("SSH-007", "SSH disconnects unresponsive clients", Severity.LOW,
          "ClientAliveInterval sends a probe to a silent client and ClientAliveCountMax missed probes close the "
          "session. The default interval is 0, which never probes. This removes dead sessions, it is not an idle "
          "timeout for a user who stays connected.",
          "ClientAliveInterval 15 and ClientAliveCountMax 3. " + RELOAD, HARDENING, keepalive),
    Check("SSH-008", "SSH login grace time is 60 seconds or less", Severity.LOW,
          "LoginGraceTime bounds how long an unauthenticated connection may stay open. The default is 120 seconds "
          "and 0 means no limit.",
          "LoginGraceTime 60. " + RELOAD, HARDENING, setting("LoginGraceTime", "120", within_a_minute)),
    Check("SSH-009", "SSH host based authentication is disabled", Severity.HIGH,
          "Host based authentication trusts the client machine instead of the user. The default is no.",
          "HostbasedAuthentication no. " + RELOAD,
          AUTHENTICATION, setting("HostbasedAuthentication", "no", refused)),
    Check("SSH-010", "SSH server configuration files are private to root", Severity.MEDIUM,
          "sshd_config and every included file must belong to root with no access for group or others. Many "
          "distributions ship them with mode 0644, which this check reports.",
          "chown root:root and chmod 600 on /etc/ssh/sshd_config and on the files it includes.",
          "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.9 | CIS: SSH server configuration", private_files),
    Check("SSH-011", "No SSH setting is shadowed by an earlier conflicting value", Severity.MEDIUM,
          "sshd keeps the first value it reads for a keyword. A drop-in under sshd_config.d that is included at "
          "the top of sshd_config therefore wins over the main file, and a later hardening line has no effect.",
          "Remove the ignored line or the earlier one so that each keyword is set once. Check with sshd -T.",
          HARDENING, shadowed),
)
