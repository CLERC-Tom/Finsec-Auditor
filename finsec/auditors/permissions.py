import stat

from finsec.auditors.host import Absent, Host, Stat, Unavailable
from finsec.auditors.model import Outcome, fails, passes, unknown

HASH_FILES = ("/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-")


def excess(path: str, found: Stat, allowed: int, root_owned: bool = True) -> list[str]:
    issues = []
    mode = stat.S_IMODE(found.mode)
    if mode & ~allowed:
        issues.append(f"{path} has mode {mode:04o}, which grants more than {allowed:04o}")
    if root_owned and found.uid != 0:
        issues.append(f"{path} is owned by uid {found.uid} instead of root")
    return issues


def shadow_gid(host: Host) -> int:
    for line in host.read("/etc/group").splitlines():
        fields = line.split(":")
        if len(fields) > 2 and fields[0] == "shadow" and fields[2].isdigit():
            return int(fields[2])
    raise Unavailable("/etc/group has no shadow group")


def group_excess(host: Host, path: str, found: Stat) -> list[str]:
    if path not in HASH_FILES or not found.mode & stat.S_IRGRP or found.gid == 0:
        return []
    if found.gid == shadow_gid(host):
        return []
    return [f"{path} is readable by gid {found.gid}, which is neither root nor shadow"]


def inspect(host: Host, limits: dict[str, int], root_owned: bool) -> tuple[list[str], list[str], list[str]]:
    issues, unresolved, checked = [], [], []
    for path, allowed in limits.items():
        try:
            found = host.stat(path)
        except Absent:
            continue
        checked.append(path)
        issues.extend(excess(path, found, allowed, root_owned))
        try:
            issues.extend(group_excess(host, path, found))
        except Unavailable as error:
            unresolved.append(f"the group of {path} cannot be judged: {error}")
    return issues, unresolved, checked


def limited(limits: dict[str, int], root_owned: bool = True, required: tuple[str, ...] = ()):
    def probe(host: Host) -> Outcome:
        issues, unresolved, checked = inspect(host, limits, root_owned)
        if not checked:
            raise Unavailable("none of these paths exist: " + ", ".join(limits))
        if issues:
            return fails("; ".join(issues))
        missing = [f"{path} does not exist" for path in required if path not in checked]
        if missing or unresolved:
            return unknown("; ".join(missing + unresolved))
        return passes("checked " + ", ".join(checked))
    return probe
