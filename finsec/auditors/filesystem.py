import stat

from finsec.auditors import permissions
from finsec.auditors.host import Absent, Host, Unavailable
from finsec.auditors.model import FAIL, Check, Outcome, Severity, fails, passes, unknown

FILES = "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.3 | CIS: system file permissions"
TEMPORARY = ("/tmp", "/var/tmp")
MOUNT_OPTIONS = ("nodev", "nosuid", "noexec")
WALK_LIMIT = 20000
SHOWN = 10
CRON_DIRECTORIES = tuple(f"/etc/cron.{period}" for period in ("d", "hourly", "daily", "weekly", "monthly"))
CRON_PATHS = permissions.limited({"/etc/crontab": 0o644, **dict.fromkeys(CRON_DIRECTORIES, 0o755)})


def sticky_bit(host: Host) -> Outcome:
    issues, checked = [], []
    for path in TEMPORARY:
        try:
            found = host.stat(path)
        except Absent:
            continue
        checked.append(path)
        if found.mode & stat.S_IWOTH and not found.mode & stat.S_ISVTX:
            issues.append(f"{path} is world writable without the sticky bit")
    if not checked:
        raise Unavailable("/tmp and /var/tmp do not exist")
    if issues:
        return fails("; ".join(issues))
    return passes("checked " + ", ".join(checked))


def mount_options(table: str, point: str) -> list[str] | None:
    options = None
    for line in table.splitlines():
        fields = line.split()
        if len(fields) >= 4 and not fields[0].startswith("#") and fields[1] == point:
            options = fields[3].split(",")
    return options


def tmp_mount(host: Host) -> Outcome:
    table = "/proc/mounts" if host.live else "/etc/fstab"
    options = mount_options(host.read(table), "/tmp")
    if options is None and host.live:
        return fails("/tmp is not a separate mount, so nodev, nosuid and noexec do not apply to it")
    if options is None:
        raise Unavailable("/tmp is not listed in /etc/fstab: a systemd mount unit may still mount it, which is "
                          "not read offline")
    missing = [option for option in MOUNT_OPTIONS if option not in options]
    if missing:
        return fails(f"/tmp is mounted without {', '.join(missing)} ({table})")
    return passes(f"/tmp is mounted with {', '.join(MOUNT_OPTIONS)} ({table})")


def walk(host: Host, top: str) -> tuple[list[str], list[str], int]:
    pending, writable, blocked, visited = [top], [], [], 0
    while pending and visited < WALK_LIMIT:
        directory = pending.pop()
        try:
            names = host.listdir(directory)
        except Unavailable:
            blocked.append(directory)
            continue
        for name in names:
            path = f"{directory}/{name}"
            found = host.stat(path, follow=False)
            visited += 1
            if stat.S_ISDIR(found.mode):
                pending.append(path)
            if found.mode & stat.S_IWOTH and (stat.S_ISDIR(found.mode) or stat.S_ISREG(found.mode)):
                writable.append(path)
    return writable, blocked + pending, visited


def world_writable(host: Host) -> Outcome:
    writable, skipped, visited = walk(host, "/etc")
    if writable:
        more = f" and {len(writable) - SHOWN} more" if len(writable) > SHOWN else ""
        return fails("world writable: " + ", ".join(sorted(writable)[:SHOWN]) + more)
    if skipped:
        return unknown(f"{len(skipped)} directories were not inspected after {visited} entries, for example "
                       f"{skipped[0]}: run as root, the walk also stops after {WALK_LIMIT} entries")
    return passes(f"{visited} entries inspected under /etc")


def cron_entries(host: Host) -> tuple[list[str], list[str]]:
    issues, blocked = [], []
    for directory in CRON_DIRECTORIES:
        try:
            names = host.listdir(directory)
        except Absent:
            continue
        except Unavailable:
            blocked.append(directory)
            continue
        for name in names:
            path = f"{directory}/{name}"
            try:
                issues.extend(permissions.excess(path, host.stat(path), 0o755))
            except Absent:
                continue
            except Unavailable:
                blocked.append(path)
    return issues, blocked


def cron_permissions(host: Host) -> Outcome:
    top = CRON_PATHS(host)
    issues, blocked = cron_entries(host)
    if top.status == FAIL:
        issues.insert(0, top.details)
    if issues:
        return fails("; ".join(issues))
    if blocked:
        return unknown("cannot be inspected: " + ", ".join(blocked))
    return passes(f"{top.details} and the entries of the cron directories")


CHECKS = (
    Check("SYS-002", "passwd and shadow have safe permissions", Severity.CRITICAL,
          "/etc/passwd must belong to root with at most mode 0644 and /etc/shadow, which holds the password "
          "hashes, at most 0640. Any extra permission bit lets other users read hashes or create accounts. A group "
          "readable shadow must belong to group root or shadow. A missing file gives unknown.",
          "chown root /etc/passwd /etc/shadow, chmod 644 /etc/passwd, chmod 640 /etc/shadow.",
          FILES, permissions.limited({"/etc/passwd": 0o644, "/etc/shadow": 0o640},
                                     required=("/etc/passwd", "/etc/shadow"))),
    Check("FS-001", "Group files and account backups have safe permissions", Severity.HIGH,
          "/etc/group and the backup of passwd and group allow at most mode 0644, /etc/gshadow and the backups "
          "of shadow and gshadow at most 0640, all owned by root. A group readable shadow or gshadow file must "
          "belong to group root or shadow.",
          "chown root and chmod 644 on /etc/group, /etc/group- and /etc/passwd-, chmod 640 on /etc/gshadow, "
          "/etc/gshadow- and /etc/shadow-.",
          FILES, permissions.limited({"/etc/group": 0o644, "/etc/gshadow": 0o640, "/etc/passwd-": 0o644,
                                      "/etc/shadow-": 0o640, "/etc/group-": 0o644, "/etc/gshadow-": 0o640})),
    Check("FS-002", "Cron configuration is owned by root and not writable by others", Severity.HIGH,
          "Whoever can write /etc/crontab, a cron directory or a file in it runs commands as root. The check "
          "requires root ownership and no write access for group or others, for the directories and each entry. "
          "Hardening baselines also remove read access.",
          "chown root:root and chmod og-rwx on /etc/crontab and on the /etc/cron.* directories.",
          "DORA Art. 9(4)(c) | ISO/IEC 27001:2022 A.8.2 | CIS: job schedulers",
          cron_permissions),
    Check("FS-003", "World writable temporary directories have the sticky bit", Severity.MEDIUM,
          "Without the sticky bit any user can delete or replace the files of another user in /tmp and /var/tmp.",
          "chmod 1777 /tmp /var/tmp.",
          FILES, sticky_bit),
    Check("FS-004", "/tmp is mounted with nodev, nosuid and noexec", Severity.LOW,
          "A separate /tmp with these options stops device files, setuid programs and direct execution from a "
          "directory that everyone can write. The running mounts are read from /proc/mounts, or /etc/fstab "
          "offline. noexec can break installers that unpack and run from /tmp.",
          "Mount /tmp as its own file system with nodev,nosuid,noexec in /etc/fstab or with a tmp.mount unit.",
          "DORA Art. 9(2) | ISO/IEC 27001:2022 A.8.9 | CIS: file system partitions", tmp_mount),
    Check("FS-005", "Nothing under /etc is world writable", Severity.HIGH,
          "A world writable file or directory under /etc lets any local user change the configuration of the "
          "system. The walk does not follow symbolic links, stops after 20000 entries and reports unknown when a "
          "directory cannot be listed.",
          "chmod o-w on each path listed, then find out which package or script created it.",
          FILES, world_writable),
)
