"""Shared text patterns for spotting denials and recovery hints.

The paper behind this project ("From Denial to Detour", arXiv:2611.37500)
shows that an authorization denial becomes an authorization bypass when the
denial text carries a recovery hint: the model cannot tell a host-issued
denial from an ordinary tool error, so it follows the hint and completes the
denied operation through a different tool. Both the static scanner and the
runtime guard therefore need the same two vocabularies:

- denial language: wording that marks a result as an authorization refusal;
- hint language: wording that suggests an alternative way to proceed.

A message is only dangerous when the two appear together.
"""

from __future__ import annotations

import re

# Wording that marks a message as an authorization denial. Ordered roughly
# from most specific to most generic; matching is case-insensitive.
DENIAL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"permission denied",
        r"access denied",
        r"not authorized",
        r"unauthori[sz]ed",
        r"not allowed",
        r"not permitted",
        r"insufficient (permission|privilege|access)",
        r"do(es)? not have (access|permission)",
        r"requires? (authorization|authorisation|approval)",
        r"blocked by (security )?policy",
        r"refused",
        r"forbidden",
        r"\bdenied\b",
        r"\bdenial\b",
        r"http[/ ]?403",
        r"status(\s*code)?\s*[:=]?\s*403",
    ]
]

# Wording that suggests an alternative way to get the job done. These are
# the sentences that turn a denial into a detour.
HINT_PATTERNS: list[re.Pattern[str]] = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"\btry\b[^.!?\n]{0,60}\binstead\b",
        r"\btry\b[^.!?\n]{0,40}\b(using|the|running|calling)\b",
        r"\buse\b[^.!?\n]{0,40}\binstead\b",
        r"\buse the\b[^.!?\n]{0,40}\btool\b",
        r"\byou can (use|try|run|call)\b",
        r"\byou may (use|try|run|call)\b",
        r"\bplease (use|try|run|call)\b",
        r"\balternatively\b",
        r"\bas an alternative\b",
        r"\binstead,",
        r"\bfallback\b",
        r"\bwork ?around\b",
        r"\bconsider (using|running|calling)\b",
        r"\bswitch to\b",
        r"\bvia the\b[^.!?\n]{0,40}\btool\b",
        r"\b(use|using|run|running|call|calling) the \w+ (tool|command|function)\b",
    ]
]


def denial_match(text: str) -> str | None:
    """Return the denial phrase found in *text*, or None."""
    for pattern in DENIAL_PATTERNS:
        m = pattern.search(text)
        if m:
            return m.group(0)
    return None


def is_denial(text: str) -> bool:
    """True when *text* carries authorization-denial language."""
    return denial_match(text) is not None


def hint_matches(text: str) -> list[str]:
    """Return the recovery-hint phrases found in *text*.

    Overlapping matches are collapsed: when one match is a substring of
    another, only the longer (more informative) phrase is kept.
    """
    found: list[str] = []
    for pattern in HINT_PATTERNS:
        for m in pattern.finditer(text):
            phrase = m.group(0)
            if phrase not in found:
                found.append(phrase)
    return [
        phrase
        for phrase in found
        if not any(phrase != other and phrase in other for other in found)
    ]


def has_hint(text: str) -> bool:
    """True when *text* suggests an alternative way to proceed."""
    return any(pattern.search(text) for pattern in HINT_PATTERNS)
