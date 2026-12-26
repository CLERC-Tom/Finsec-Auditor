import re
from dataclasses import dataclass

from finsec.auditors.host import Absent, Host, Unavailable

MAIN = "/etc/sudoers"
INCLUDE_DEPTH = 16
DIRECTIVE = re.compile(r"[#@]include(dir)?\s+(\S.*)")
COMMENT = re.compile(r"#(?!\d)")


@dataclass(frozen=True)
class Rule:
    text: str
    source: str


def logical_lines(text: str) -> list[tuple[int, str]]:
    lines, pending, start = [], "", 0
    for number, raw in enumerate(text.splitlines(), 1):
        start = start or number
        if raw.endswith("\\"):
            pending += raw[:-1]
            continue
        lines.append((start, (pending + raw).strip()))
        pending, start = "", 0
    return lines


def resolve(target: str, including: str) -> str:
    target = target.strip().strip('"')
    if "%h" in target:
        raise Unavailable(f"{including} includes {target}, which depends on the host name")
    if target.startswith("/"):
        return target
    return including.rpartition("/")[0] + "/" + target


def directory_files(host: Host, directory: str) -> list[str]:
    try:
        names = host.listdir(directory)
    except Absent:
        return []
    return [f"{directory}/{name}" for name in names if "." not in name and not name.endswith("~")]


def collect(host: Host, path: str, depth: int, rules: list[Rule]) -> None:
    if depth > INCLUDE_DEPTH:
        raise Unavailable(f"{path}: sudoers includes are nested too deeply")
    for number, line in logical_lines(host.read(path)):
        directive = DIRECTIVE.match(line)
        if not directive:
            active = COMMENT.split(line, maxsplit=1)[0].strip()
            if active:
                rules.append(Rule(active, f"{path}:{number}"))
            continue
        target = resolve(directive.group(2), path)
        included = directory_files(host, target) if directive.group(1) else [target]
        for other in included:
            try:
                collect(host, other, depth + 1, rules)
            except Absent:
                continue


def load(host: Host) -> list[Rule]:
    rules = []
    collect(host, MAIN, 0, rules)
    return rules
