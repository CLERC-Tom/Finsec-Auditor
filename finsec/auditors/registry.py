import sys

from finsec.auditors import accounts
from finsec.auditors import filesystem
from finsec.auditors import network
from finsec.auditors import ssh
from finsec.auditors import system
from finsec.auditors.host import Host, LiveHost, Unavailable, offline
from finsec.auditors.model import Check, Finding, unknown
from finsec.errors import Invalid

FAMILIES = {
    "ssh": ssh.CHECKS,
    "network": network.CHECKS,
    "accounts": accounts.CHECKS,
    "system": system.CHECKS,
    "filesystem": filesystem.CHECKS,
}


def evaluate(check: Check, family: str, host: Host) -> Finding:
    try:
        outcome = check.probe(host)
    except Unavailable as error:
        outcome = unknown(str(error))
    return Finding(check.check_id, check.title, check.description, check.severity, check.remediation,
                   check.mapping, outcome.status, outcome.details, family)


def audit(host: Host, families=()) -> list[Finding]:
    strangers = sorted(set(families) - set(FAMILIES))
    if strangers:
        raise Invalid("Unknown family: " + ", ".join(strangers))
    findings = []
    for family, checks in FAMILIES.items():
        if families and family not in families:
            continue
        findings.extend(evaluate(check, family, host) for check in checks)
    return findings


def run_linux_audit(root: str | None = None, families=()) -> list[Finding]:
    if root:
        return audit(offline(root), families)
    if sys.platform != "linux":
        raise Invalid("The live audit only runs on Linux. Use --root DIR to audit an extracted file system.")
    return audit(LiveHost(), families)
