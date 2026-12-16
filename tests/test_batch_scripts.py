"""Static safety tests for launch.bat and stop.bat.

Guards against historical cmd.exe regressions documented in CHANGELOG.md and
CLAUDE.md (non-ASCII bytes mangling on OEM code pages, unescaped closing
parentheses inside `if (...)` blocks, and critical launcher invariants).
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BATCH_FILES = ["launch.bat", "stop.bat"]


@pytest.mark.parametrize("name", BATCH_FILES)
def test_batch_files_are_pure_ascii(name: str):
    raw = (REPO_ROOT / name).read_bytes()
    non_ascii = [(i, b) for i, b in enumerate(raw) if b > 127]
    assert not non_ascii, f"{name} contains non-ASCII bytes: {non_ascii[:5]}"


@pytest.mark.parametrize("name", BATCH_FILES)
def test_batch_files_have_no_unescaped_paren_hazards_in_blocks(name: str):
    """Ensure no `rem` or `echo` line inside a parenthesized block has an
    unescaped `)` (which prematurely closes the cmd.exe block)."""
    lines = (REPO_ROOT / name).read_text(encoding="ascii").splitlines()
    depth = 0
    for idx, raw in enumerate(lines, 1):
        s = raw.strip()
        if not s:
            continue
        lower = s.lower()
        is_rem = lower.startswith("rem ") or lower == "rem" or s.startswith("::")
        if is_rem:
            assert not (depth > 0 and ")" in s), (
                f"{name}:{idx}: unescaped ')' inside rem within block (depth={depth}): {s}"
            )
            continue

        # Check echo lines inside a block for unescaped closing parens
        if depth > 0 and (lower.startswith("echo ") or lower.startswith("echo.")):
            i = 0
            while i < len(s):
                if s[i] == "^":
                    i += 2
                    continue
                assert s[i] != ")", (
                    f"{name}:{idx}: unescaped ')' in echo inside block (depth={depth}): {s}"
                )
                i += 1
            continue

        in_quotes = False
        i = 0
        while i < len(s):
            ch = s[i]
            if ch == "^":
                i += 2
                continue
            if ch == '"':
                in_quotes = not in_quotes
            elif not in_quotes:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    assert depth > 0, f"{name}:{idx}: unmatched ')' on line: {s}"
                    depth -= 1
            i += 1
    assert depth == 0, f"{name}: unbalanced block parentheses (final depth={depth})"


def test_launch_bat_preserves_critical_invariants():
    text = (REPO_ROOT / "launch.bat").read_text(encoding="ascii")
    # CLAUDE.md invariants
    assert "sysconfig.get_path('scripts')" in text
    assert "connection_strategy=lazy" in text
    assert "upstream_cert=false" in text
    assert "bridge_port" in text
    assert "InternetSetOption" in text
    # VBScript must not be used (deprecated/removed in Win11 24H2+)
    assert "WScript.Shell" not in text
    assert "cscript" not in text
