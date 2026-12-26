import json

import click
from rich.markup import escape

from finsec import console
from finsec.auditors import catalog
from finsec.auditors.model import FAIL, PASS, UNKNOWN, Finding, tally
from finsec.auditors.registry import FAMILIES, run_linux_audit
from finsec.errors import Invalid
from finsec.reports import compare, read_report, snapshot

RESULT_COLUMNS = ["id", "status", "severity", "title", "mapping"]
REVIEW_COLUMNS = ["id", "status", "details", "remediation"]
CATALOGUE_COLUMNS = ["id", "family", "severity", "title", "mapping"]


def as_row(finding: Finding) -> dict:
    return {"id": finding.check_id, "family": finding.family, "status": finding.status,
            "severity": finding.severity.value, "title": finding.title, "details": finding.details,
            "remediation": finding.remediation, "mapping": finding.mapping}


def cells(rows: list[dict], columns: list[str]) -> list[list[str]]:
    return [[escape(row[column]) for column in columns] for row in rows]


def summary(findings: list[Finding]) -> str:
    counts = tally(findings)
    line = f"{counts[PASS]} pass, {counts[FAIL]} fail, {counts[UNKNOWN]} unknown."
    if counts["score"] is None:
        return f"{line} No score: no check could be decided."
    return (f"{line} Score {counts['score']}% of the {counts['decided']} decided checks, "
            f"{counts[UNKNOWN]} unknown checks are not counted.")


def show(findings: list[Finding]) -> None:
    rows = [as_row(finding) for finding in findings]
    console.table("Linux host audit", RESULT_COLUMNS, cells(rows, RESULT_COLUMNS))
    review = [row for row in rows if row["status"] != PASS]
    if review:
        console.table("To review", REVIEW_COLUMNS, cells(review, REVIEW_COLUMNS))
    click.echo(summary(findings))


def write_snapshot(findings: list[Finding], output: str) -> None:
    try:
        payload = json.dumps(snapshot(findings), indent=2)
        with open(output, "x", encoding="utf-8") as stream:
            stream.write(payload + "\n")
    except (OSError, ValueError) as error:
        raise click.ClickException(str(error)) from error


@click.group(help="Audit the hardening of a Linux host.")
def audit():
    pass


@audit.command("linux", help="Run the host checks on this machine, or on a file system extracted under --root.")
@click.option("--root", type=click.Path(exists=True, file_okay=False),
              help="Audit the file system under DIR without running any command. Owners and modes are only "
                   "trusted when the tree was extracted as root or is a mounted image.")
@click.option("--output", "-o", type=click.Path(dir_okay=False),
              help="Create a new JSON snapshot. An existing file is never overwritten.")
@click.option("--only", "families", multiple=True, type=click.Choice(sorted(FAMILIES)),
              help="Limit the audit to one family of checks. Repeat the option for several.")
@click.option("--json", "as_json", is_flag=True, help="Print the findings as JSON.")
def audit_linux(root, output, families, as_json):
    try:
        findings = run_linux_audit(root, families)
    except Invalid as error:
        raise click.ClickException(str(error)) from error
    if as_json:
        click.echo(json.dumps([as_row(finding) for finding in findings], indent=2))
    else:
        show(findings)
    if output:
        write_snapshot(findings, output)


@audit.command("checks", help="List every host check with its family, severity and mapping.")
@click.option("--json", "as_json", is_flag=True, help="Print the catalogue as JSON.")
def audit_checks(as_json):
    console.emit(catalog.entries(), CATALOGUE_COLUMNS, "Host checks", as_json)


@click.command(help="Compare two snapshots without running any host checks.")
@click.argument("baseline", type=click.Path(exists=True, dir_okay=False))
@click.argument("current", type=click.Path(exists=True, dir_okay=False))
def diff(baseline, current):
    try:
        changes = compare(read_report(baseline), read_report(current))
    except (OSError, ValueError) as error:
        raise click.BadParameter(str(error)) from error
    click.echo(json.dumps(changes, indent=2))
    if changes["missing"] or changes["unknown"]:
        raise click.exceptions.Exit(2)
    if changes["regressed"]:
        raise click.exceptions.Exit(1)
