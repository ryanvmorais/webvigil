"""
Fail the dependency audit only on high, critical or unknown severity.

pip-audit exits with an error on any advisory, of any severity, and does not report the severity.
This script reads its JSON report, looks up the severity of each advisory in the OSV API and fails
only on high or critical: that is the severity that justifies updating before the 7-day wait on
dependencies. Low and moderate go to the log and wait for the normal update. An advisory with no
known severity (no GHSA record, or the lookup failed) fails too: without the data, the script does
not assume it is minor.

The severity is the one from the GitHub Advisory Database, the ``database_specific.severity`` field
of the GHSA record in OSV; a PYSEC or CVE advisory is looked up through its aliases. Standard
library only.

Usage::

    uvx pip-audit --requirement requirements.txt --format json --output audit.json || true
    uv run --no-project scripts/audit_severity.py audit.json

Exit code: 0 with no high, critical or unknown advisory; 1 with any; 2 when the report is missing or
is not pip-audit's JSON.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# The record of an advisory in the OSV API, by identifier (GHSA, PYSEC or CVE).
OSV_URL: Final = "https://api.osv.dev/v1/vulns/{}"

# How long an OSV lookup may take: it answers in under a second, and 30 s covers a bad network
# without leaving the job hanging. A lookup that times out becomes unknown severity, which fails.
TIMEOUT: Final = 30

# The severity set when no record reports one.
UNKNOWN: Final = "UNKNOWN"

# The GitHub Advisory Database labels, from mildest to gravest, with the name shown in the log.
LABELS: Final = {
    "LOW": "low",
    "MODERATE": "moderate",
    "HIGH": "high",
    "CRITICAL": "critical",
    UNKNOWN: "unknown",
}

# What fails: the severity that justifies skipping the 7-day wait, and the one that is not known.
FAILS: Final = frozenset({"HIGH", "CRITICAL", UNKNOWN})

# The exit codes of the script.
EXIT_OK: Final = 0
EXIT_FAILED: Final = 1
EXIT_INVALID_REPORT: Final = 2

# Whoever fetches the record of an advisory: returns OSV's JSON, or ``None`` if OSV has no such
# advisory.
type Lookup = Callable[[str], dict[str, Any] | None]


# ---------------------------------------------------------------------------
# The pip-audit report
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Advisory:
    """
    A vulnerability advisory on a dependency, as pip-audit reports it.

    Attributes:
        package (str): The dependency name.
        version (str): The version pinned in the lock.
        ident (str): The main identifier of the advisory (PYSEC, GHSA or CVE).
        aliases (tuple[str, ...]): The other identifiers of the same advisory.
        fixes (tuple[str, ...]): The versions that fix it, empty if there is no fix yet.
    """

    package: str
    version: str
    ident: str
    aliases: tuple[str, ...]
    fixes: tuple[str, ...]


def read_report(text: str) -> list[Advisory]:
    """
    Read the advisories from pip-audit's JSON report (``--format json``).

    Args:
        text (str): The content of the file pip-audit wrote.

    Returns:
        list[Advisory]: One item per advisory, in report order; empty if nothing was found.

    Raises:
        ValueError: The text is not JSON, or lacks pip-audit's ``dependencies`` list.
    """
    data = json.loads(text)
    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        raise ValueError("the JSON has no pip-audit 'dependencies' list")
    advisories: list[Advisory] = []
    for dependency in data["dependencies"]:
        # A dependency pip-audit skipped (``skip_reason``) carries no ``vulns``.
        for vuln in dependency.get("vulns", []):
            advisories.append(
                Advisory(
                    package=str(dependency["name"]),
                    version=str(dependency.get("version", "?")),
                    ident=str(vuln["id"]),
                    aliases=tuple(str(alias) for alias in vuln.get("aliases", [])),
                    fixes=tuple(str(version) for version in vuln.get("fix_versions", [])),
                )
            )
    return advisories


# ---------------------------------------------------------------------------
# Severity in OSV
# ---------------------------------------------------------------------------


def query_osv(ident: str) -> dict[str, Any] | None:
    """
    Fetch the record of an advisory from the OSV API.

    Args:
        ident (str): The advisory identifier.

    Returns:
        dict[str, Any] | None: The record, or ``None`` if OSV does not know the advisory.

    Raises:
        OSError: The lookup failed (network, timeout or an error response other than 404).
    """
    url = OSV_URL.format(urllib.parse.quote(ident, safe=""))
    try:
        # The URL is fixed to https; only the identifier comes from the report, and it is escaped.
        with urllib.request.urlopen(url, timeout=TIMEOUT) as response:
            record: dict[str, Any] = json.load(response)
    except urllib.error.HTTPError as error:
        # The error carries the open response; closing it keeps the connection from waiting on the
        # garbage collector.
        error.close()
        if error.code == 404:
            return None
        raise
    return record


def severity(advisory: Advisory, lookup: Lookup) -> str:
    """
    Find the severity of an advisory from its GHSA record in OSV.

    The GHSA identifiers are looked up first, because only they carry the severity; a PYSEC or CVE
    record may point, in its aliases, to a GHSA that pip-audit did not list.

    Args:
        advisory (Advisory): The advisory from the report.
        lookup (Lookup): Whoever fetches the record from OSV; the tests pass a fake OSV.

    Returns:
        str: ``LOW``, ``MODERATE``, ``HIGH``, ``CRITICAL`` or ``UNKNOWN``.
    """
    pending = sorted(
        {advisory.ident, *advisory.aliases}, key=lambda ident: not ident.startswith("GHSA-")
    )
    seen: set[str] = set()
    while pending:
        ident = pending.pop(0)
        if ident in seen:
            continue
        seen.add(ident)
        try:
            record = lookup(ident)
        except (OSError, ValueError):
            # Network or a bad response: try the other identifiers; with none left, it is unknown.
            continue
        if record is None:
            continue
        label = record.get("database_specific", {}).get("severity")
        if isinstance(label, str) and label.upper() in LABELS:
            return label.upper()
        found = [alias for alias in record.get("aliases", []) if isinstance(alias, str)]
        pending = [alias for alias in found if alias.startswith("GHSA-")] + pending
    return UNKNOWN


# ---------------------------------------------------------------------------
# Command line
# ---------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    """
    Build the command-line parser.

    Returns:
        argparse.ArgumentParser: With the positional report argument.
    """
    parser = argparse.ArgumentParser(
        description="Fail the audit only on high, critical or unknown severity."
    )
    parser.add_argument("report", type=Path, help="the JSON file pip-audit wrote")
    return parser


def main(argv: Sequence[str] | None = None, *, lookup: Lookup = query_osv) -> int:
    """
    Run the script.

    Args:
        argv (Sequence[str] | None): The arguments; ``None`` for the command line's.
        lookup (Lookup): Whoever fetches the record from OSV; the tests pass a fake OSV.

    Returns:
        int: ``0`` with no failing advisory, ``1`` with any, ``2`` with a missing or invalid report.
    """
    args = _parser().parse_args(argv)
    path: Path = args.report
    try:
        advisories = read_report(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"error: pip-audit report missing or invalid ({path}): {error}", file=sys.stderr)
        return EXIT_INVALID_REPORT

    if not advisories:
        print("No known vulnerability in the dependencies.")
        return EXIT_OK

    failures = 0
    for advisory in advisories:
        level = severity(advisory, lookup)
        fix = ", ".join(advisory.fixes) or "no fixed version"
        mark = "FAIL" if level in FAILS else "warning"
        print(
            f"{mark:<8}{advisory.package} {advisory.version}  {advisory.ident}  "
            f"severity {LABELS[level]}  (fix: {fix})"
        )
        failures += level in FAILS

    if failures:
        print(f"{failures} advisory(ies) of high, critical or unknown severity: update now.")
        return EXIT_FAILED
    print("Only low or moderate severity advisories: they wait for the normal update.")
    return EXIT_OK


if __name__ == "__main__":
    # A console that cannot represent a character swaps it instead of dropping the report.
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="replace")
    sys.exit(main())
