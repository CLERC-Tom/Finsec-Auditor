from finsec.auditors.registry import FAMILIES


def entries() -> list[dict]:
    rows = []
    for family, checks in FAMILIES.items():
        for check in checks:
            rows.append({"id": check.check_id, "family": family, "severity": check.severity.value,
                         "title": check.title, "mapping": check.mapping})
    return rows


def titles() -> dict[str, str]:
    return {entry["id"]: entry["title"] for entry in entries()}
