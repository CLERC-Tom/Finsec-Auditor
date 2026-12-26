import fnmatch
from dataclasses import dataclass

from finsec.auditors import dropins
from finsec.auditors.host import Absent, Host, Unavailable
from finsec.auditors.model import Outcome, fails, passes, unknown

DIRECTORIES = ("/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d", "/lib/sysctl.d")
MAIN = "/etc/sysctl.conf"


@dataclass(frozen=True)
class Entry:
    key: str
    value: str | None
    source: str


def parse(text: str, path: str) -> list[Entry]:
    entries = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        name, separator, value = line.partition("=")
        key = name.strip().lstrip("-").replace("/", ".")
        if separator:
            entries.append(Entry(key, value.strip(), f"{path}:{number}"))
        elif name.startswith("-"):
            entries.append(Entry(key, None, f"{path}:{number}"))
    return entries


def load(host: Host, paths: list[str]) -> list[Entry]:
    entries = []
    for path in paths:
        try:
            entries.extend(parse(host.read(path), path))
        except Absent:
            continue
    return entries


def effective(entries: list[Entry], key: str) -> Entry | None:
    explicit = [entry for entry in entries if entry.key == key]
    assigned = [entry for entry in explicit if entry.value is not None]
    if assigned:
        return assigned[-1]
    if explicit:
        return None
    globbed = [entry for entry in entries
               if "*" in entry.key and entry.value is not None and fnmatch.fnmatchcase(key, entry.key)]
    return globbed[-1] if globbed else None


def configured(host: Host, key: str) -> Entry:
    layered = load(host, dropins.layered(host, DIRECTORIES))
    by_systemd = effective(layered, key)
    by_procps = effective(layered + load(host, [MAIN]), key)
    if by_procps is None:
        raise Unavailable(f"{key} is not set in the sysctl configuration and the running kernel is not read offline")
    if by_systemd is None or by_systemd.value != by_procps.value:
        raise Unavailable(f"{key} is set at {by_procps.source} but systemd-sysctl and sysctl --system "
                          "would not load the same value")
    return by_systemd


def read(host: Host, key: str) -> tuple[str, str]:
    if host.live:
        return host.read("/proc/sys/" + key.replace(".", "/")).strip(), "running kernel"
    entry = configured(host, key)
    return entry.value, f"{entry.source}, not the running kernel"


def observe(host: Host, key: str, accepted: tuple[str, ...]) -> tuple[str, str]:
    try:
        value, source = read(host, key)
    except Absent as error:
        if host.live and key.startswith("net.ipv6."):
            return "skipped", f"{key} does not exist because IPv6 is disabled"
        return "unread", str(error)
    except Unavailable as error:
        return "unread", str(error)
    state = "right" if value in accepted else "wrong"
    return state, f"{key} = {value} ({source})"


def expect(expected: dict[str, tuple[str, ...]]):
    def probe(host: Host) -> Outcome:
        notes = {"right": [], "wrong": [], "unread": [], "skipped": []}
        for key, accepted in expected.items():
            state, note = observe(host, key, accepted)
            notes[state].append(note)
        if notes["wrong"]:
            return fails("; ".join(notes["wrong"] + notes["unread"]))
        if notes["unread"] or not notes["right"]:
            return unknown("; ".join(notes["unread"] + notes["skipped"]))
        return passes("; ".join(notes["right"] + notes["skipped"]))
    return probe
