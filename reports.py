import json
from pathlib import Path


def validate(report):
    if not isinstance(report, dict) or report.get("schema") != "finsec/v1":
        raise ValueError("Expected a finsec/v1 report")
    checks = report.get("checks")
    if not isinstance(checks, list) or not checks:
        raise ValueError("Expected a non-empty list of checks")
    results = {}
    for row in checks:
        if not isinstance(row, dict):
            raise ValueError("Expected a check object")
        key = row.get("id")
        if not isinstance(key, str) or not key.strip() or key in results:
            raise ValueError("Missing or duplicate check ID")
        if row.get("status") not in ("pass", "fail", "unknown"):
            raise ValueError(f"Invalid status for {key}")
        results[key] = row["status"]
    return results


def snapshot(findings):
    checks = []
    for finding in findings:
        status = "pass" if finding.passed else "fail"
        if finding.check_id == "SSH-000":
            status = "unknown"
        checks.append({"id": finding.check_id, "status": status})
    report = {"schema": "finsec/v1", "checks": checks}
    validate(report)
    return report


def read_report(path):
    return validate(json.loads(Path(path).read_text(encoding="utf-8")))


def compare(before, after):
    changes = {"regressed": [], "resolved": [], "still_failing": [],
               "added": [], "missing": [], "unknown": []}
    for key in sorted(before.keys() | after.keys()):
        old, new = before.get(key), after.get(key)
        if old is None:
            changes["added"].append(key)
        if new is None:
            changes["missing"].append(key)
        elif "unknown" in (old, new):
            changes["unknown"].append(key)
        elif new == "fail":
            bucket = "still_failing" if old == "fail" else "regressed"
            changes[bucket].append(key)
        elif old == "fail":
            changes["resolved"].append(key)
    return changes
