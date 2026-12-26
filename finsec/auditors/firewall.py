import re

from finsec.auditors import systemd
from finsec.auditors.host import Absent, Host, Unavailable
from finsec.auditors.model import Outcome, fails, passes, unknown

FILTERING = "filtering"
OPEN = "open"
UNCLEAR = "unclear"
UNREAD = "unread"
MISSING = "missing"
IP_FAMILIES = ("ip", "ip6", "inet")
INCOMING_HOOK = re.compile(r"type filter hook (input|prerouting|ingress)")


def output(host: Host, argv: list[str]) -> str:
    result = host.run(argv)
    if result.code != 0:
        reason = (result.stderr or result.stdout).strip().splitlines()
        raise Unavailable(f"{' '.join(argv)} failed: {reason[0] if reason else 'no message'}")
    return result.stdout


def ufw(host: Host) -> tuple[str, str]:
    if re.search(r"^Status: active", output(host, ["ufw", "status"]), re.MULTILINE):
        return FILTERING, "UFW is active"
    return OPEN, "UFW is inactive"


def firewalld(host: Host) -> tuple[str, str]:
    if host.run(["firewall-cmd", "--state"]).stdout.strip() == "running":
        return FILTERING, "firewalld is running"
    return OPEN, "firewalld is not running"


def chain_rules(lines: list[str], start: int) -> list[str]:
    rules = []
    for line in lines[start + 1:]:
        if line == "}":
            break
        if line:
            rules.append(line)
    return rules


def nftables(host: Host) -> tuple[str, str]:
    lines = [line.strip() for line in output(host, ["nft", "list", "ruleset"]).splitlines()]
    states, drops, family = [], set(), ""
    for index, line in enumerate(lines):
        if line.startswith("table "):
            family = line.split()[1]
        if family not in IP_FAMILIES or not INCOMING_HOOK.search(line):
            continue
        if "policy drop" in line:
            drops.add(family)
        else:
            states.append(UNCLEAR if chain_rules(lines, index) else OPEN)
    if "inet" in drops or {"ip", "ip6"} <= drops:
        return FILTERING, "an nftables chain drops incoming packets by default"
    if drops:
        return UNCLEAR, f"nftables drops by default for {', '.join(drops)} only, the other IP version may be open"
    if UNCLEAR in states:
        return UNCLEAR, "an nftables chain accepts by default and holds rules that this check does not interpret"
    return OPEN, "nftables holds no rule on incoming IP packets"


def input_chain(host: Host, tool: str) -> tuple[str, str]:
    lines = output(host, [tool, "-S", "INPUT"]).splitlines()
    if not lines:
        raise Unavailable(f"{tool} -S INPUT printed nothing")
    if not lines[0].endswith("ACCEPT"):
        return FILTERING, f"the {tool} INPUT policy is DROP"
    if any(line.startswith("-A") for line in lines[1:]):
        return UNCLEAR, f"the {tool} INPUT policy is ACCEPT with rules that this check does not interpret"
    return OPEN, f"the {tool} INPUT chain is empty with an ACCEPT policy"


def iptables(host: Host) -> tuple[str, str]:
    first = input_chain(host, "iptables")
    try:
        second = input_chain(host, "ip6tables")
    except Unavailable as error:
        if first[0] != FILTERING:
            return first
        return UNCLEAR, f"{first[1]}, but IPv6 filtering could not be read: {error}"
    states = (first[0], second[0])
    notes = f"{first[1]}, {second[1]}"
    if states == (FILTERING, FILTERING):
        return FILTERING, notes
    if FILTERING in states or UNCLEAR in states:
        return UNCLEAR, notes
    return OPEN, notes


def survey(host: Host, probes) -> list[tuple[str, str]]:
    answers = []
    for probe in probes:
        try:
            answers.append(probe(host))
        except Absent as error:
            answers.append((MISSING, str(error)))
        except Unavailable as error:
            answers.append((UNREAD, str(error)))
    return answers


def live_state(host: Host) -> Outcome:
    kernel = survey(host, (nftables, iptables))
    answers = survey(host, (ufw, firewalld)) + kernel
    for state, note in answers:
        if state == FILTERING:
            return passes(note)
    notes = "; ".join(note for _, note in answers)
    kernel_states = [state for state, _ in kernel]
    undecided = UNCLEAR in kernel_states or UNREAD in kernel_states or OPEN not in kernel_states
    return unknown(notes) if undecided else fails(notes)


def boot_state(host: Host) -> Outcome:
    try:
        enabled = re.search(r"^ENABLED=yes", host.read("/etc/ufw/ufw.conf"), re.MULTILINE)
    except Absent:
        enabled = None
    if enabled and systemd.service_state(host, ("ufw.service",)) == "enabled":
        return passes("UFW is enabled at boot in /etc/ufw/ufw.conf, the loaded rules are not read offline")
    if systemd.service_state(host, ("firewalld.service",)) == "enabled":
        return passes("firewalld is enabled at boot, the loaded rules are not read offline")
    return unknown("neither UFW nor firewalld is enabled at boot, and rules loaded by other means cannot be read "
                   "offline")


def state(host: Host) -> Outcome:
    return live_state(host) if host.live else boot_state(host)
