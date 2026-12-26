import fnmatch
import re
from dataclasses import dataclass

from finsec.auditors.host import Absent, Host, Unavailable

MAIN = "/etc/ssh/sshd_config"
INCLUDE_DEPTH = 16
HEAD = re.compile(r"([A-Za-z0-9]+)(?:\s*=\s*|\s+|$)(.*)")
TOKEN = re.compile(r'"([^"]*)"|(\S+)')
WILDCARD = re.compile(r"[*?\[]")
DURATION = re.compile(r"(\d+)([smhdw]?)")
ALIASES = {"challengeresponseauthentication": "kbdinteractiveauthentication"}
SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


@dataclass(frozen=True)
class Setting:
    keyword: str
    values: tuple[str, ...]
    source: str
    match: str

    @property
    def value(self) -> str:
        return self.values[0].lower() if self.values else ""


@dataclass
class Config:
    settings: list[Setting]
    files: list[str]


def split(line: str) -> tuple[str, tuple[str, ...]]:
    head = HEAD.match(line.strip())
    if not head:
        return "", ()
    values = []
    for quoted, bare in TOKEN.findall(head.group(2)):
        if bare.startswith("#"):
            break
        values.append(quoted or bare)
    return head.group(1).lower(), tuple(values)


def step(host: Host, bases: list[str], part: str) -> list[str]:
    if not WILDCARD.search(part):
        return [f"{base}/{part}" for base in bases]
    matches = []
    for base in bases:
        try:
            names = host.listdir(base or "/")
        except Absent:
            continue
        for name in names:
            hidden = name.startswith(".") and not part.startswith(".")
            if fnmatch.fnmatchcase(name, part) and not hidden:
                matches.append(f"{base}/{name}")
    return matches


def expand(host: Host, pattern: str) -> list[str]:
    if not pattern.startswith("/"):
        pattern = f"/etc/ssh/{pattern}"
    paths = [""]
    for part in pattern.strip("/").split("/"):
        paths = step(host, paths, part)
    return sorted(paths)


def include(host: Host, patterns: tuple[str, ...], match: str, depth: int, config: Config) -> None:
    for pattern in patterns:
        for path in expand(host, pattern):
            try:
                collect(host, path, match, depth + 1, config)
            except Absent:
                continue


def collect(host: Host, path: str, match: str, depth: int, config: Config) -> None:
    if depth > INCLUDE_DEPTH:
        raise Unavailable(f"{path}: Include directives are nested too deeply")
    text = host.read(path)
    config.files.append(path)
    for number, line in enumerate(text.splitlines(), 1):
        keyword, values = split(line)
        keyword = ALIASES.get(keyword, keyword)
        if keyword == "match":
            match = " ".join(values)
        elif keyword == "include":
            include(host, values, match, depth, config)
        elif keyword:
            config.settings.append(Setting(keyword, values, f"{path}:{number}", match))


def load(host: Host) -> Config:
    config = Config([], [])
    collect(host, MAIN, "", 0, config)
    return config


def everywhere(config: Config, keyword: str) -> list[Setting]:
    return [setting for setting in config.settings if setting.keyword == keyword.lower() and not setting.match]


def effective(config: Config, keyword: str) -> tuple[Setting | None, list[Setting]]:
    exceptions = []
    for setting in config.settings:
        if setting.keyword != keyword.lower() or not setting.match:
            continue
        if setting.match.lower() == "all":
            return setting, exceptions
        exceptions.append(setting)
    found = everywhere(config, keyword)
    return (found[0] if found else None), exceptions


def seconds(text: str) -> int:
    parts = DURATION.findall(text)
    if not parts or "".join(number + unit for number, unit in parts) != text:
        raise ValueError(text)
    return sum(int(number) * SECONDS[unit] for number, unit in parts)


def address_port(address: str) -> str:
    if address.startswith("["):
        return address.partition("]:")[2]
    if address.count(":") == 1:
        return address.partition(":")[2]
    return ""


def listening_ports(config: Config) -> set[int]:
    ports = [setting.value for setting in everywhere(config, "Port")] or ["22"]
    addresses = [setting.value for setting in everywhere(config, "ListenAddress")]
    chosen = set()
    for address in addresses:
        explicit = address_port(address)
        chosen.update([explicit] if explicit else ports)
    return {int(port) for port in chosen or ports}
