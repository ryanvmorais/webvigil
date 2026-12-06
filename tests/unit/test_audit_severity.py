"""
Tests of the audit severity filter (``scripts/audit_severity.py``).

The promise: only high, critical or unknown fail; low and moderate pass, and a missing report, or
one outside pip-audit's format, is an error, never a pass.
Isolation: OSV is a dictionary passed in place of the lookup, and the report is a file in
``tmp_path``. The real lookup is only exercised with ``urlopen`` swapped out; nothing touches the
network.
"""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

import audit_severity
from audit_severity import Advisory, main, query_osv, severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _osv(records: dict[str, dict[str, Any]]) -> audit_severity.Lookup:
    """
    Build a fake OSV from the known records.

    Args:
        records (dict[str, dict[str, Any]]): The record of each identifier.

    Returns:
        audit_severity.Lookup: Returns the record, or ``None`` for what it does not know.
    """
    return records.get


def _ghsa(ghsa_severity: str, *aliases: str) -> dict[str, Any]:
    """
    Build a GHSA record with the GitHub Advisory Database severity.

    Args:
        ghsa_severity (str): The label (``LOW``, ``MODERATE``, ``HIGH``, ``CRITICAL``).
        *aliases (str): The aliases of the record.

    Returns:
        dict[str, Any]: The record, in the OSV API format.
    """
    return {"aliases": list(aliases), "database_specific": {"severity": ghsa_severity}}


def _report(tmp_path: Path, *vulns: dict[str, Any], skipped: bool = False) -> Path:
    """
    Write a pip-audit report with one dependency and its advisories.

    Args:
        tmp_path (Path): The test's temporary folder.
        *vulns (dict[str, Any]): The dependency's advisories, as pip-audit writes them.
        skipped (bool): Add a dependency pip-audit skipped (no ``vulns``).

    Returns:
        Path: The file path.
    """
    dependencies: list[dict[str, Any]] = [
        {"name": "package", "version": "1.0", "vulns": list(vulns)}
    ]
    if skipped:
        dependencies.append({"name": "local", "skip_reason": "not on PyPI"})
    path = tmp_path / "audit.json"
    path.write_text(json.dumps({"dependencies": dependencies, "fixes": []}), encoding="utf-8")
    return path


def _vuln(ident: str, *aliases: str) -> dict[str, Any]:
    """
    Build an advisory in pip-audit's format.

    Args:
        ident (str): The main identifier.
        *aliases (str): The other identifiers.

    Returns:
        dict[str, Any]: The advisory, with one fixed version.
    """
    return {"id": ident, "aliases": list(aliases), "fix_versions": ["1.1"], "description": "..."}


# ---------------------------------------------------------------------------
# The ruler: what fails and what passes
# ---------------------------------------------------------------------------


def test_report_without_advisories_passes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _report(tmp_path, skipped=True)

    assert main([str(path)], lookup=_osv({})) == 0
    assert "No known vulnerability" in capsys.readouterr().out


def test_low_and_moderate_pass_and_show_in_the_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _report(tmp_path, _vuln("GHSA-low"), _vuln("GHSA-moderate"))
    osv = _osv({"GHSA-low": _ghsa("LOW"), "GHSA-moderate": _ghsa("MODERATE")})

    assert main([str(path)], lookup=osv) == 0
    output = capsys.readouterr().out
    assert "GHSA-low  severity low" in output
    assert "GHSA-moderate  severity moderate" in output
    assert "FAIL" not in output


@pytest.mark.parametrize("label", ["HIGH", "CRITICAL"])
def test_high_and_critical_fail(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], label: str
) -> None:
    # Control: a low one next to it does not hide the grave one.
    path = _report(tmp_path, _vuln("GHSA-low"), _vuln("GHSA-grave"))
    osv = _osv({"GHSA-low": _ghsa("LOW"), "GHSA-grave": _ghsa(label)})

    assert main([str(path)], lookup=osv) == 1
    assert f"FAIL    package 1.0  GHSA-grave  severity {label.lower()}" in capsys.readouterr().out


def test_pysec_advisory_uses_the_severity_of_the_ghsa_alias(tmp_path: Path) -> None:
    path = _report(tmp_path, _vuln("PYSEC-2026-1", "CVE-2026-1", "GHSA-alias"))
    looked_up: list[str] = []

    def osv(ident: str) -> dict[str, Any] | None:
        looked_up.append(ident)
        return {"GHSA-alias": _ghsa("HIGH")}.get(ident)

    assert main([str(path)], lookup=osv) == 1
    # The GHSA goes first: it is the only one that carries the severity.
    assert looked_up == ["GHSA-alias"]


def test_pysec_record_leads_to_the_ghsa_pip_audit_did_not_list() -> None:
    advisory = Advisory("package", "1.0", "PYSEC-2026-2", (), ("1.1",))
    osv = _osv(
        {
            "PYSEC-2026-2": {"aliases": ["CVE-2026-2", "GHSA-hidden"], "database_specific": {}},
            "GHSA-hidden": _ghsa("CRITICAL"),
        }
    )

    assert severity(advisory, osv) == "CRITICAL"


def test_no_severity_in_any_record_fails(tmp_path: Path) -> None:
    path = _report(tmp_path, _vuln("PYSEC-2026-3", "CVE-2026-3"))
    osv = _osv({"PYSEC-2026-3": {"aliases": ["CVE-2026-3"], "database_specific": {}}})

    assert main([str(path)], lookup=osv) == 1


def test_failed_lookup_becomes_unknown_and_fails(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = _report(tmp_path, _vuln("GHSA-network"))

    def osv(ident: str) -> dict[str, Any] | None:
        raise OSError("no network")

    assert main([str(path)], lookup=osv) == 1
    assert "severity unknown" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Missing or invalid report
# ---------------------------------------------------------------------------


def test_missing_report_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(tmp_path / "does-not-exist.json")], lookup=_osv({})) == 2
    assert "missing or invalid" in capsys.readouterr().err


@pytest.mark.parametrize("text", ["not json", "[]", '{"fixes": []}'])
def test_report_outside_the_format_is_an_error(tmp_path: Path, text: str) -> None:
    path = tmp_path / "audit.json"
    path.write_text(text, encoding="utf-8")

    assert main([str(path)], lookup=_osv({})) == 2


# ---------------------------------------------------------------------------
# The OSV lookup, with urlopen swapped out
# ---------------------------------------------------------------------------


def test_lookup_builds_the_url_and_reads_the_record(monkeypatch: pytest.MonkeyPatch) -> None:
    requests: list[str] = []

    def urlopen(url: str, timeout: int) -> io.BytesIO:
        requests.append(url)
        return io.BytesIO(json.dumps(_ghsa("HIGH")).encode())

    monkeypatch.setattr("urllib.request.urlopen", urlopen)

    assert query_osv("GHSA-a/b") == _ghsa("HIGH")
    assert requests == ["https://api.osv.dev/v1/vulns/GHSA-a%2Fb"]


@pytest.mark.parametrize(("code", "expected"), [(404, None), (500, OSError)])
def test_lookup_treats_404_as_unknown_and_propagates_the_rest(
    monkeypatch: pytest.MonkeyPatch, code: int, expected: type[Exception] | None
) -> None:
    def urlopen(url: str, timeout: int) -> io.BytesIO:
        raise urllib.error.HTTPError(url, code, "error", {}, None)  # type: ignore[arg-type]

    monkeypatch.setattr("urllib.request.urlopen", urlopen)

    if expected is None:
        assert query_osv("GHSA-x") is None
    else:
        with pytest.raises(expected):
            query_osv("GHSA-x")
