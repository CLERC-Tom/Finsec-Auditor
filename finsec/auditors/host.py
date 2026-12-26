import os
import stat
import subprocess
from dataclasses import dataclass
from typing import Protocol

from finsec.errors import Invalid

COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
COMMAND_TIMEOUT = 10
SYMLINK_LIMIT = 40


class Unavailable(Exception):
    pass


class Absent(Unavailable):
    pass


@dataclass(frozen=True)
class Stat:
    mode: int
    uid: int
    gid: int = 0


@dataclass(frozen=True)
class Result:
    code: int
    stdout: str
    stderr: str


class Host(Protocol):
    live: bool

    def read(self, path: str) -> str: ...

    def stat(self, path: str, follow: bool = True) -> Stat: ...

    def listdir(self, path: str) -> list[str]: ...

    def run(self, argv: list[str]) -> Result: ...


def failure(error: OSError, path: str) -> Unavailable:
    if isinstance(error, (FileNotFoundError, NotADirectoryError)):
        return Absent(f"{path} does not exist")
    return Unavailable(f"{path}: {error.strerror or error}")


def read_text(real: str, path: str) -> str:
    try:
        with open(real, encoding="utf-8", errors="replace") as stream:
            return stream.read()
    except OSError as error:
        raise failure(error, path) from None


def stat_of(real: str, path: str, follow: bool) -> Stat:
    try:
        found = os.stat(real) if follow else os.lstat(real)
    except OSError as error:
        raise failure(error, path) from None
    return Stat(found.st_mode, found.st_uid, found.st_gid)


def names_in(real: str, path: str) -> list[str]:
    try:
        return sorted(os.listdir(real))
    except OSError as error:
        raise failure(error, path) from None


def exists(host: Host, path: str) -> bool:
    directory, _, name = path.rpartition("/")
    try:
        return name in host.listdir(directory or "/")
    except Absent:
        return False


class LiveHost:
    live = True

    def read(self, path: str) -> str:
        return read_text(path, path)

    def stat(self, path: str, follow: bool = True) -> Stat:
        return stat_of(path, path, follow)

    def listdir(self, path: str) -> list[str]:
        return names_in(path, path)

    def run(self, argv: list[str]) -> Result:
        environment = {"PATH": COMMAND_PATH, "LC_ALL": "C"}
        try:
            done = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                                  timeout=COMMAND_TIMEOUT, env=environment, check=False)
        except FileNotFoundError:
            raise Absent(f"{argv[0]} is not installed") from None
        except subprocess.TimeoutExpired:
            raise Unavailable(f"{argv[0]} did not answer within {COMMAND_TIMEOUT} seconds") from None
        except OSError as error:
            raise failure(error, argv[0]) from None
        return Result(done.returncode, done.stdout, done.stderr)


class OfflineHost:
    live = False

    def __init__(self, root: str, modes_preserved: bool):
        self.root = os.path.abspath(root)
        self.modes_preserved = modes_preserved

    def locate(self, path: str, follow: bool = True) -> str:
        pending = [part for part in path.split("/") if part not in ("", ".")]
        current = self.root
        hops = 0
        while pending:
            part = pending.pop(0)
            candidate = os.path.join(current, part)
            if part == "..":
                current = current if current == self.root else os.path.dirname(current)
            elif os.path.islink(candidate) and (pending or follow):
                hops += 1
                if hops > SYMLINK_LIMIT:
                    raise Unavailable(f"{path}: too many symbolic links")
                target = os.readlink(candidate)
                current = self.root if target.startswith("/") else current
                pending = [piece for piece in target.split("/") if piece not in ("", ".")] + pending
            else:
                current = candidate
        return current

    def read(self, path: str) -> str:
        real = self.locate(path)
        try:
            found = os.stat(real)
            if stat.S_ISCHR(found.st_mode) and found.st_rdev == os.stat(os.devnull).st_rdev:
                return ""
        except OSError as error:
            raise failure(error, path) from None
        if not stat.S_ISREG(found.st_mode):
            raise Unavailable(f"{path} is not a regular file")
        return read_text(real, path)

    def stat(self, path: str, follow: bool = True) -> Stat:
        if not self.modes_preserved:
            raise Unavailable("owners and modes were not preserved when this tree was extracted (etc is not owned by "
                              "root): extract it as root or mount the image")
        return stat_of(self.locate(path, follow), path, follow=False)

    def listdir(self, path: str) -> list[str]:
        return names_in(self.locate(path), path)

    def run(self, argv: list[str]) -> Result:
        raise Unavailable(f"{argv[0]} is not run against an offline root")


def offline(root: str) -> OfflineHost:
    try:
        owner = os.lstat(os.path.join(root, "etc")).st_uid
    except OSError:
        raise Invalid(f"{root} does not look like a Linux file system: it has no etc directory") from None
    return OfflineHost(root, modes_preserved=owner == 0)
