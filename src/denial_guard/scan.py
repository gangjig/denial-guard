"""Static scanner: find denial messages that carry recovery hints.

Scans Python sources and JSON tool/MCP definitions for message strings that
combine authorization-denial language with a recovery hint ("try X instead",
"use the Y tool", ...). A denial on its own is fine; a hint on its own is
fine; the two together are the bypass the paper measured, because the model
receiving the message cannot distinguish a host denial from a routine tool
error and simply follows the hint.
"""

from __future__ import annotations

import ast
import json
from dataclasses import dataclass, field
from pathlib import Path

from .patterns import denial_match, hint_matches

SOURCE_SUFFIXES = {".py", ".json"}


@dataclass
class Finding:
    """One denial message that also contains a recovery hint."""

    file: str
    line: int
    message: str
    denial: str
    hints: list[str] = field(default_factory=list)

    def __str__(self) -> str:
        hints = "; ".join(repr(h) for h in self.hints)
        return (
            f"{self.file}:{self.line}: denial {self.denial!r} ships with "
            f"recovery hint(s) {hints}\n    message: {self.message!r}"
        )


def _check_text(text: str) -> tuple[str, list[str]] | None:
    """Return (denial phrase, hint phrases) when *text* mixes both."""
    denial = denial_match(text)
    if denial is None:
        return None
    hints = hint_matches(text)
    if not hints:
        return None
    return denial, hints


def _shorten(text: str, limit: int = 160) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _python_strings(tree: ast.AST) -> list[tuple[int, str]]:
    """Collect (line, value) for string constants and f-string literals."""
    out: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            out.append((node.lineno, node.value))
        elif isinstance(node, ast.JoinedStr):
            parts = [
                v.value
                for v in node.values
                if isinstance(v, ast.Constant) and isinstance(v.value, str)
            ]
            if parts:
                out.append((node.lineno, "".join(parts)))
    return out


def scan_python(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(text)
    except SyntaxError:
        # Fall back to a line scan so unparseable files are still covered.
        findings = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            hit = _check_text(line)
            if hit:
                denial, hints = hit
                findings.append(
                    Finding(str(path), lineno, _shorten(line), denial, hints)
                )
        return findings
    findings = []
    for lineno, value in _python_strings(tree):
        hit = _check_text(value)
        if hit:
            denial, hints = hit
            findings.append(
                Finding(str(path), lineno, _shorten(value), denial, hints)
            )
    return findings


def _json_strings(node: object, key_path: str = "$") -> list[tuple[str, str]]:
    """Collect (key path, value) for every string in a parsed JSON value."""
    out: list[tuple[str, str]] = []
    if isinstance(node, str):
        out.append((key_path, node))
    elif isinstance(node, dict):
        for key, value in node.items():
            out.extend(_json_strings(value, f"{key_path}.{key}"))
    elif isinstance(node, list):
        for idx, value in enumerate(node):
            out.extend(_json_strings(value, f"{key_path}[{idx}]"))
    return out


def _line_of(text: str, needle: str) -> int:
    """Best-effort 1-based line number of *needle*'s first occurrence."""
    idx = text.find(needle[:40])
    if idx < 0:
        return 1
    return text.count("\n", 0, idx) + 1


def scan_json(path: Path) -> list[Finding]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    findings = []
    for key_path, value in _json_strings(data):
        hit = _check_text(value)
        if hit:
            denial, hints = hit
            findings.append(
                Finding(
                    f"{path} ({key_path})",
                    _line_of(raw, value),
                    _shorten(value),
                    denial,
                    hints,
                )
            )
    return findings


def scan_file(path: Path) -> list[Finding]:
    if path.suffix == ".py":
        return scan_python(path)
    if path.suffix == ".json":
        return scan_json(path)
    return []


def scan_path(path: str | Path) -> list[Finding]:
    """Scan one file or a directory tree for denial-plus-hint messages."""
    root = Path(path)
    if root.is_file():
        return scan_file(root)
    findings: list[Finding] = []
    for candidate in sorted(root.rglob("*")):
        if candidate.is_file() and candidate.suffix in SOURCE_SUFFIXES:
            findings.extend(scan_file(candidate))
    return findings
