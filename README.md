# FinSec-Auditor

Compare two Linux audit snapshots to find new failures, confirmed fixes and gaps in coverage. The comparison works offline and needs no host privileges.

## Try it with synthetic data

From the repository root with Python 3.10 or later on Linux or macOS, run

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install click==8.1.7 rich==13.7.0
python -m unittest -v
printf '%s\n' '{"schema":"finsec/v1","checks":[{"id":"A","status":"fail"},{"id":"B","status":"fail"}]}' > before.json
printf '%s\n' '{"schema":"finsec/v1","checks":[{"id":"A","status":"pass"}]}' > after.json
python main.py diff before.json after.json
```

The example exits with code 2. A passed on the second run, but B disappeared. Counting both as fixes would hide a loss of coverage.

| Exit | Meaning |
| --- | --- |
| 0 | No regression detected. Existing failures may remain. |
| 1 | A passing check failed or a new check failed. |
| 2 | Missing checks, unknown results or invalid input. Takes precedence over regressions. |

The JSON output lists changed IDs and persistent failures. A new failure appears under both `added` and `regressed`. Unchanged passes are omitted.

## Capture a snapshot

On an authorised Linux host, run `python main.py audit linux --output baseline.json`. Repeat with a fresh filename after a change. Compare runs from the same host, collector version and privilege level. The tool does not verify those conditions.

Snapshots contain check IDs and statuses only. They omit hostnames, raw evidence and remediation text. Existing files are never overwritten. The terminal may still display sensitive details.

## Scope

The original collector checks SSH configuration, firewall status, automatic updates and local accounts. It uses local heuristics and can misinterpret missing permissions or distribution-specific defaults. The snapshot treats an inaccessible SSH configuration (`SSH-000`) as unknown. Other results retain the collector's verdicts.

Framework references are illustrative. A passing result does not establish regulatory compliance. AWS collection is not implemented.

## From remote access to recovery testing

[Remote access](https://github.com/CLERC-Tom/Personnal_VPN_Tunnel) → **FinSec-Auditor** → [Evidence Ledger](https://github.com/CLERC-Tom/evidence-ledger) → [Restore Drill](https://github.com/CLERC-Tom/restore-drill)

Comparing snapshots shows what changed, but a quarterly review also requires knowing when the checks ran. Since FinSec snapshots lack timestamps, [Evidence Ledger](https://github.com/CLERC-Tom/evidence-ledger) uses observation dates from a separate inventory to flag stale or missing evidence.
