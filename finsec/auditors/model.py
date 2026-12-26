from dataclasses import dataclass
from enum import Enum
from typing import Callable

PASS = "pass"
FAIL = "fail"
UNKNOWN = "unknown"


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True)
class Outcome:
    status: str
    details: str


@dataclass(frozen=True)
class Check:
    check_id: str
    title: str
    severity: Severity
    description: str
    remediation: str
    mapping: str
    probe: Callable


@dataclass(frozen=True)
class Finding:
    check_id: str
    title: str
    description: str
    severity: Severity
    remediation: str
    mapping: str
    status: str
    details: str = ""
    family: str = ""

    @property
    def passed(self) -> bool:
        return self.status == PASS


def passes(details: str) -> Outcome:
    return Outcome(PASS, details)


def fails(details: str) -> Outcome:
    return Outcome(FAIL, details)


def unknown(details: str) -> Outcome:
    return Outcome(UNKNOWN, details)


def tally(findings) -> dict:
    counts = {PASS: 0, FAIL: 0, UNKNOWN: 0}
    for finding in findings:
        counts[finding.status] += 1
    decided = counts[PASS] + counts[FAIL]
    score = counts[PASS] * 100 // decided if decided else None
    return {**counts, "decided": decided, "score": score}
