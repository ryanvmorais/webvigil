"""
Tests of what the workflows promise and the linters do not check.

One promise: the lock audit goes through the filter that fails only on high, critical or unknown
severity.
Isolation: the workflows are read as text (no YAML library); nothing is executed and nothing
touches the network.
"""

from __future__ import annotations

import re
from pathlib import Path

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# The workflows folder, from the repository root (two levels above this test's folder).
_WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"

# The workflows that run pip-audit over the lock.
_AUDITS = ("pip-audit.yml",)


# ---------------------------------------------------------------------------
# The lock audit
# ---------------------------------------------------------------------------


def test_lock_audit_goes_through_the_severity_filter() -> None:
    for name in _AUDITS:
        # The long command is broken with a trailing `\`; join it before searching.
        text = re.sub(r" \\\n\s+", " ", (_WORKFLOWS / name).read_text(encoding="utf-8"))
        audits = [line for line in text.splitlines() if "pip-audit --requirement" in line]

        # pip-audit writes the JSON and the filter decides; without the filter, any advisory fails.
        assert len(audits) == 1, name
        assert "--format json --output audit.json" in audits[0], name
        assert "run: uv run --no-project scripts/audit_severity.py audit.json" in text, name
