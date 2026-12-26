import re

from finsec.auditors import sudoers
from finsec.auditors.host import Absent, Host, Unavailable
from finsec.auditors.model import Check, Outcome, Severity, fails, passes, unknown

PASSWORDS = "DORA Art. 9(4)(d) | ISO/IEC 27001:2022 A.5.17 | CIS: shadow password suite"
PAM_PASSWORD_FILES = ("/etc/pam.d/common-password", "/etc/pam.d/system-auth", "/etc/pam.d/password-auth")
PWQUALITY = "/etc/security/pwquality.conf"
STRONG_HASHES = ("SHA256", "SHA512", "BCRYPT", "YESCRYPT")
WEAK_HASHES = ("DES", "MD5")
STRONG_OPTIONS = {"sha256", "sha512", "blowfish", "yescrypt"}
WEAK_OPTIONS = {"md5", "bigcrypt"}
QUALITY_LINE = re.compile(r"^[ \t]*(minlen|enforcing)\b([ \t]*=)?[ \t]*(\S*)", re.MULTILINE)
MINIMUM_LENGTH = 14
MAXIMUM_AGE = 365


def records(host: Host, path: str) -> list[list[str]]:
    lines = [line for line in host.read(path).splitlines() if line.strip() and line[0] not in "#+-"]
    if not lines:
        raise Unavailable(f"{path} holds no account")
    return [line.split(":") for line in lines]


def empty_passwords(host: Host) -> Outcome:
    names = set()
    for path in ("/etc/passwd", "/etc/shadow"):
        names.update(fields[0] for fields in records(host, path) if len(fields) > 1 and fields[1] == "")
    if names:
        return fails("no password is needed for: " + ", ".join(sorted(names)))
    return passes("no empty password field in /etc/passwd or /etc/shadow")


def single_superuser(host: Host) -> Outcome:
    extra = [fields[0] for fields in records(host, "/etc/passwd")
             if len(fields) > 2 and fields[2] == "0" and fields[0] != "root"]
    if extra:
        return fails("UID 0 is also given to: " + ", ".join(sorted(extra)))
    return passes("root is the only local account with UID 0")


def login_defs(host: Host) -> dict[str, str]:
    settings = {}
    for line in host.read("/etc/login.defs").splitlines():
        fields = line.split(None, 1)
        if len(fields) == 2 and not fields[0].startswith("#"):
            settings[fields[0]] = fields[1].strip().strip('"')
    return settings


def password_ageing(host: Host) -> Outcome:
    value = login_defs(host).get("PASS_MAX_DAYS")
    if value is None:
        return fails("PASS_MAX_DAYS is not set in /etc/login.defs, so new passwords never expire")
    if not re.fullmatch(r"-?\d+", value):
        return unknown(f"PASS_MAX_DAYS {value} is not a number")
    if 1 <= int(value) <= MAXIMUM_AGE:
        return passes(f"PASS_MAX_DAYS {value}")
    return fails(f"PASS_MAX_DAYS {value}")


def password_hashing(host: Host) -> Outcome:
    options = [set(line.split("#")[0].split()) for line in pam_password_lines(host, "pam_unix.so")]
    weak = sorted(set().union(*options) & WEAK_OPTIONS)
    if weak:
        return fails("pam_unix hashes new passwords with " + ", ".join(weak))
    if options and all(found & STRONG_OPTIONS for found in options):
        chosen = sorted(set().union(*options) & STRONG_OPTIONS)
        return passes("pam_unix hashes new passwords with " + ", ".join(chosen))
    return login_defs_hashing(host)


def login_defs_hashing(host: Host) -> Outcome:
    method = login_defs(host).get("ENCRYPT_METHOD", "").upper()
    if method in STRONG_HASHES:
        return passes(f"ENCRYPT_METHOD {method}")
    if method in WEAK_HASHES:
        return fails(f"ENCRYPT_METHOD {method}")
    if method:
        return unknown(f"ENCRYPT_METHOD {method} is not a method this check knows")
    return unknown("ENCRYPT_METHOD is not set in /etc/login.defs: the method then comes from the PAM configuration "
                   "of the distribution")


def quality_files(host: Host) -> list[str]:
    try:
        names = host.listdir(f"{PWQUALITY}.d")
    except Absent:
        names = []
    return [f"{PWQUALITY}.d/{name}" for name in names if name.endswith(".conf")] + [PWQUALITY]


def quality_settings(host: Host) -> tuple[dict[str, str], list[str]]:
    settings, ambiguous = {}, []
    for path in quality_files(host):
        try:
            text = host.read(path)
        except Absent:
            continue
        for name, equals, value in QUALITY_LINE.findall(text):
            if equals:
                settings[name] = value
            else:
                ambiguous.append(f"{name} in {path}")
    return settings, ambiguous


def pam_password_lines(host: Host, module: str) -> list[str]:
    lines = []
    for path in PAM_PASSWORD_FILES:
        try:
            text = host.read(path)
        except Absent:
            continue
        for line in text.splitlines():
            fields = line.split()
            if fields and fields[0].lstrip("-") == "password" and module in line.split("#")[0]:
                lines.append(line)
    return lines


def password_length(host: Host) -> Outcome:
    lines = pam_password_lines(host, "pam_pwquality.so")
    if not lines:
        return unknown("pam_pwquality is not referenced in " + ", ".join(PAM_PASSWORD_FILES) + ": another module "
                       "may enforce a length, review the PAM password stack")
    settings, ambiguous = quality_settings(host)
    if settings.get("enforcing") == "0" or any(re.search(r"\benforcing=0\b", line) for line in lines):
        return fails("enforcing is 0, so a password that breaks the rules is only warned about")
    if ambiguous:
        return unknown("the library may or may not read a line without an equals sign: " + ", ".join(ambiguous))
    return shortest_length(lines, settings.get("minlen"))


def shortest_length(lines: list[str], configured: str | None) -> Outcome:
    lengths = []
    for line in lines:
        argument = re.search(r"\bminlen=(\S+)", line)
        lengths.append(argument.group(1) if argument else configured)
    if None in lengths:
        return fails("minlen is not set, so the library default applies, which is below 14")
    if not all(length.isdigit() for length in lengths):
        return unknown("minlen has a value that is not a number: " + ", ".join(lengths))
    shortest = min(int(length) for length in lengths)
    if shortest >= MINIMUM_LENGTH:
        return passes(f"pam_pwquality requires {shortest} characters")
    return fails(f"pam_pwquality requires {shortest} characters, fewer than {MINIMUM_LENGTH}")


def sudo_asks_password(host: Host) -> Outcome:
    try:
        rules = sudoers.load(host)
    except Absent:
        return unknown("/etc/sudoers does not exist: sudo may be absent or configured elsewhere")
    lenient = [rule for rule in rules
               if re.search(r"\bNOPASSWD\s*:", rule.text) or re.match(r"Defaults.*!\s*authenticate", rule.text)]
    if lenient:
        return fails("; ".join(f"{rule.source}: {rule.text}" for rule in lenient))
    return passes(f"no NOPASSWD tag and no !authenticate default in {len(rules)} sudoers lines")


CHECKS = (
    Check("SYS-003", "No account has an empty password", Severity.CRITICAL,
          "An empty password field in /etc/passwd or /etc/shadow lets anyone open the account without a credential "
          "wherever empty passwords are accepted. Locked accounts (! or *) are not concerned. Only local files are "
          "read, not LDAP or other name services.",
          "Set a password with passwd NAME or lock the account with passwd -l NAME.",
          "DORA Art. 9(4)(d) | ISO/IEC 27001:2022 A.8.5 | CIS: local user accounts", empty_passwords),
    Check("ACC-001", "Only root has UID 0", Severity.CRITICAL,
          "Any account with UID 0 is root under another name and escapes the controls placed on root. Only "
          "/etc/passwd is read, not LDAP or other name services.",
          "Give the account its own UID with usermod -u, or remove it with userdel.",
          "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.2 | CIS: local user accounts", single_superuser),
    Check("ACC-002", "Passwords of new accounts expire within 365 days", Severity.LOW,
          "PASS_MAX_DAYS in /etc/login.defs sets the expiry given to accounts created later. It does not change "
          "existing accounts, whose expiry is in /etc/shadow. Audit baselines ask for a maximum age, while NIST "
          "SP 800-63B advises against periodic changes: apply the policy of the organisation.",
          "Set PASS_MAX_DAYS 365 in /etc/login.defs and run chage --maxdays 365 NAME for existing accounts.",
          PASSWORDS, password_ageing),
    Check("ACC-003", "Passwords are hashed with a strong method", Severity.HIGH,
          "ENCRYPT_METHOD in /etc/login.defs must be SHA512, YESCRYPT, SHA256 or BCRYPT. DES and MD5 hashes are "
          "cracked quickly once /etc/shadow leaks. An option on the pam_unix password line takes precedence: md5 or "
          "bigcrypt fails, sha256, sha512, blowfish or yescrypt passes. Existing hashes stay as they are until the "
          "password changes.",
          "Set ENCRYPT_METHOD YESCRYPT or SHA512 in /etc/login.defs, align pam_unix, then renew old passwords.",
          "DORA Art. 9(4)(d) | ISO/IEC 27001:2022 A.8.24 | CIS: shadow password suite", password_hashing),
    Check("ACC-004", "Passwords need at least 14 characters", Severity.MEDIUM,
          "The length comes from minlen on the pam_pwquality line of the PAM password stack, or else from "
          "/etc/security/pwquality.conf, which wins over its drop-ins. enforcing = 0 fails, and a setting written "
          "without an equals sign is unknown. Without pam_pwquality in the stack the result is unknown because "
          "another module may apply.",
          "Install pam_pwquality, set minlen = 14 in /etc/security/pwquality.conf and remove a lower minlen "
          "argument from the PAM configuration.",
          PASSWORDS, password_length),
    Check("ACC-005", "sudo always asks for a password", Severity.HIGH,
          "A NOPASSWD rule or a !authenticate default lets whoever takes over the session of a user become root "
          "without knowing a password. /etc/sudoers and the files it includes are read. Without /etc/sudoers the "
          "result is unknown.",
          "Remove the NOPASSWD tag with visudo, or restrict the rule to the exact commands that need it.",
          "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.2 | CIS: privilege escalation with sudo", sudo_asks_password),
)
