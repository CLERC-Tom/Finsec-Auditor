from finsec.auditors.host import Absent, Host, Unavailable

UNITS_ROOT = "/etc/systemd/system"
RUNNING = ("active", "enabled")


def masked(host: Host, unit: str) -> bool:
    try:
        return not host.read(f"{UNITS_ROOT}/{unit}")
    except Absent:
        return True


def boot_state(host: Host, units: tuple[str, ...]) -> str:
    try:
        entries = host.listdir(UNITS_ROOT)
    except Absent:
        raise Unavailable(f"{UNITS_ROOT} does not exist: units enabled at boot cannot be determined") from None
    wanted = set()
    for entry in entries:
        if entry.endswith(".wants"):
            wanted |= set(host.listdir(f"{UNITS_ROOT}/{entry}")) & set(units)
    for unit in sorted(wanted):
        if unit not in entries or not masked(host, unit):
            return "enabled"
    return "disabled"


def service_state(host: Host, units: tuple[str, ...]) -> str:
    if not host.live:
        return boot_state(host, units)
    result = host.run(["systemctl", "is-active", *units])
    states = result.stdout.split()
    if not states:
        raise Unavailable("systemctl could not reach the service manager")
    return "active" if "active" in states else "inactive"
