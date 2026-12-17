"""
What is versioned is written for whoever cloned the repository.

No tracked file names the maintainer, except the authorship and license metadata, and the
Claude Code guidance (``CLAUDE.md``, ``.claude/``) and the specs do not depend on commands
(skills) that exist only on the maintainer's machine. No tracked file points at a place that
only exists there either: a home folder, the maintainer's private notes, a rule file outside
the repository, a link to a chat session or a note in an assistant's memory. Steps only the
maintainer runs (accounts, tokens, announcements) live outside the repository; the role ("the
maintainer") takes the place of the name. The tests read ``git ls-files``, so they skip outside
a clone (a source archive, which has no ``.git``); inside one, a ``git`` that fails is a failure,
never a skip.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[2]

# Authorship and license are metadata, so the name stays. This file names it in the rule below.
# The vendored Public Suffix List is a third party's file, copied unchanged: its contributor
# credits are other people, and editing it would break the hash in its PROVENANCE.json.
_MAY_NAME_THE_MAINTAINER = {
    "LICENSE",
    "NOTICE",
    "pyproject.toml",
    "src/webvigil/core/data/public_suffix_list.dat",
    "tests/unit/test_impersonality.py",
}

_NAME = re.compile(r"\bRyan\b")

# Commands of personal skills: whoever clones the repository does not have them. The lookbehind
# keeps a path such as ``docs/stack.md`` or ``/specs/`` from matching.
_PERSONAL_COMMAND = re.compile(
    r"(?<![\w/.-])/(spec|idioma|estilo-arquivos|fechar-sessao|revisar-dependabot"
    r"|nova-interface|stack|novo-projeto|preparar-release|qualidade(?:-python)?"
    r"|limpar-branches|retrospectiva|atualizar-[a-z]+|auditoria-[a-z]+|enxugar-[a-z]+)"
    r"(?![\w-])"
)

# What only resolves on the maintainer's machine: the home folder (Windows or Linux), the
# assistant's global configuration, the private notes, a rule that lives outside the repository,
# and a link to a chat artifact. A placeholder home folder in an example (``C:\Users\you``,
# ``/home/app``) is not the maintainer's and does not match.
_ONLY_ON_THE_MAINTAINERS_MACHINE = re.compile(
    r"CLAUDE\.md global|regra global|~[/\\]\.claude\b|[A-Za-z]:[/\\]+Users[/\\]+ryanv\b"
    r"|/home/ryan[a-z]*\b|orientacoes-pessoais|claude\.ai/(?:code/)?artifacts?/",
    re.IGNORECASE,
)

# A link to a note in an assistant's memory: a wikilink with a hyphenated name, or a path under
# ``memory/``. TOML's array-of-tables (``[[entry]]``) has no hyphen and does not match.
_MEMORY_LINK = re.compile(
    r"\[\[[a-z0-9]+(?:-[a-z0-9]+)+\]\]|(?<![\w/-])memory/[a-z0-9]+(?:-[a-z0-9]+)+"
)


# ---------------------------------------------------------------------------
# Support
# ---------------------------------------------------------------------------


def _tracked_files() -> list[str]:
    """
    List the files git tracks.

    Returns:
        list[str]: Paths relative to the repository root. Empty outside a clone (no ``.git``);
        inside one, a ``git`` that is missing or fails raises, so the tests fail instead of
        skipping.
    """
    if not (_ROOT / ".git").exists():
        return []
    out = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=_ROOT,
        capture_output=True,
        check=True,
    ).stdout
    return [name for name in out.decode("utf-8").split("\0") if name]


# A source archive has no .git and is skipped; inside a clone a failing git is a failure.
_INSIDE_A_CLONE = (_ROOT / ".git").exists()
_TRACKED = _tracked_files()
pytestmark = pytest.mark.skipif(not _INSIDE_A_CLONE, reason="not inside a git clone")


def _matches(paths: list[str], pattern: re.Pattern[str]) -> list[str]:
    """
    Find the lines of the given files that match a pattern.

    A file that is not UTF-8 text (an image, a font) has nothing to check and is skipped.

    Args:
        paths (list[str]): Paths relative to the repository root.
        pattern (re.Pattern[str]): What to look for on each line.

    Returns:
        list[str]: One ``path:line (match)`` entry per matching line.
    """
    found = []
    for path in paths:
        try:
            text = (_ROOT / path).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            match = pattern.search(line)
            if match:
                found.append(f"{path}:{number} ({match.group(0)})")
    return found


# ---------------------------------------------------------------------------
# The maintainer's name
# ---------------------------------------------------------------------------


def test_the_maintainers_name_only_appears_in_authorship_and_license_files() -> None:
    """Cite the role ("the maintainer") instead of the name, or keep the passage out of the repo."""
    paths = [p for p in _TRACKED if p not in _MAY_NAME_THE_MAINTAINER]

    assert _matches(paths, _NAME) == []


# ---------------------------------------------------------------------------
# Guidance for Claude Code and the specs
# ---------------------------------------------------------------------------


def test_claude_guidance_and_specs_do_not_cite_personal_skills() -> None:
    """Describe the rule in the file itself: a contributor's checkout has no such command."""
    paths = [p for p in _TRACKED if p == "CLAUDE.md" or p.startswith((".claude/", "specs/"))]
    assert "CLAUDE.md" in paths

    assert _matches(paths, _PERSONAL_COMMAND) == []


# Written out apart from the pattern on purpose: a word dropped from the pattern fails its case.
_EVERY_COMMAND = [
    "spec",
    "idioma",
    "estilo-arquivos",
    "fechar-sessao",
    "atualizar-docs",
    "atualizar-dependencias",
    "revisar-dependabot",
    "nova-interface",
    "stack",
    "novo-projeto",
    "preparar-release",
    "atualizar-ferramentas",
    "qualidade",
    "qualidade-python",
    "limpar-branches",
    "enxugar-memoria",
    "enxugar-skill",
    "retrospectiva",
    "auditoria-testes",
    "auditoria-seguranca",
    "auditoria-impessoalidade",
]


@pytest.mark.parametrize("skill", _EVERY_COMMAND)
def test_the_skill_pattern_catches_each_command_and_not_the_same_word_in_a_path(
    skill: str,
) -> None:
    """Guard the guard, one command at a time: a word left out of the pattern fails here."""
    assert _PERSONAL_COMMAND.search(f"run `/{skill}` first"), skill
    assert not _PERSONAL_COMMAND.search(f"see docs/{skill}.md and https://example.com/{skill}")


def test_the_skill_pattern_matches_a_command_and_not_a_path() -> None:
    """Guard the guard: a command is caught, a path with the same word is not."""
    assert _PERSONAL_COMMAND.search("driven by the `/spec` skill")
    assert _PERSONAL_COMMAND.search("Ready for `/spec design`")
    assert not _PERSONAL_COMMAND.search("specs/001-foundation and docs/stack.md")
    assert not _PERSONAL_COMMAND.search("see /specs/README.md")
    assert not _PERSONAL_COMMAND.search("https://example.com/spec")


# ---------------------------------------------------------------------------
# Places that only exist on the maintainer's machine
# ---------------------------------------------------------------------------


def test_no_tracked_file_points_at_the_maintainers_machine_or_a_chat_session() -> None:
    """Write the rule or the path into the repository itself: a clone has none of these places."""
    paths = [p for p in _TRACKED if p != "tests/unit/test_impersonality.py"]
    assert "CLAUDE.md" in paths

    assert _matches(paths, _ONLY_ON_THE_MAINTAINERS_MACHINE) == []


def test_no_document_links_to_an_assistants_memory() -> None:
    """Write the decision and its reason in the spec: a clone has no memory folder to open."""
    paths = [p for p in _TRACKED if p.endswith(".md")]
    assert "specs/README.md" in paths

    assert _matches(paths, _MEMORY_LINK) == []


@pytest.mark.parametrize(
    "line",
    [
        "see ~/.claude/CLAUDE.md",
        r"open C:\Users\ryanv\Documents",
        "open C:/Users/ryanv/Documents",
        "cd /home/ryan/projects",
        "cd /home/ryanv/projects",
        "moved to orientacoes-pessoais/webvigil",
        "segue a regra global",
        "regra do CLAUDE.md global",
        "https://claude.ai/artifacts/0000",
        "https://claude.ai/code/artifact/0000",
    ],
)
def test_the_machine_pattern_catches_each_place(line: str) -> None:
    """Guard the guard, one place at a time: an alternative dropped from the pattern fails here."""
    assert _ONLY_ON_THE_MAINTAINERS_MACHINE.search(line), line


@pytest.mark.parametrize(
    "line",
    [
        r"C:\Users\you\project",
        "/home/app/webvigil",
        "edit .claude/settings.json",
        "https://claude.ai/",
    ],
)
def test_the_machine_pattern_leaves_a_placeholder_alone(line: str) -> None:
    """A placeholder home folder, the repository's own ``.claude/`` and the bare site pass."""
    assert not _ONLY_ON_THE_MAINTAINERS_MACHINE.search(line), line


def test_the_memory_pattern_catches_a_note_and_not_a_toml_table() -> None:
    """Guard the guard: a memory link is caught, TOML's array-of-tables and in-memory are not."""
    assert _MEMORY_LINK.search("the seam keeps it cheap ([[osv-provider-deferred]])")
    assert _MEMORY_LINK.search("recorded at the time (`memory/osv-provider-deferred`)")
    assert not _MEMORY_LINK.search("an array of `[[entry]]` tables")
    assert not _MEMORY_LINK.search("an in-memory/cache-only table")
