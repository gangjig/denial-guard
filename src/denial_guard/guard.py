"""Runtime guard: strip hints from denials and remember what was denied.

Two defenses, both taken from the paper's evaluation (arXiv:2611.37500):

1. When a tool result is an authorization denial, remove any sentence that
   carries a recovery hint before the text reaches the model. In the paper
   this alone cut high-risk detours from 63% to 18%.
2. Keep a session ledger of denied operations. Before a later tool call
   runs, check whether it would achieve the same effect as a denied
   operation -- same action family, same target -- even through a different
   tool. In the paper, adding this memory brought detours to 0%, while the
   rate of legitimate task recovery barely moved (82% vs 83%).

Matching is deliberately pragmatic: effects are normalized to an action
family (delete / write / read / execute / ...) plus a target string
extracted from the call arguments, including path-like tokens inside shell
command strings. See the README's Limitations section for what this does
and does not promise.
"""

from __future__ import annotations

import json
import re
import shlex
import time
from dataclasses import dataclass, field

from .patterns import has_hint, is_denial

CANONICAL_DENIAL = "Permission denied: the requested operation is not authorized."

# Action families: verbs that produce the same kind of effect are grouped
# so a denial of one verb also covers its synonyms in other tools.
_FAMILY_VERBS: dict[str, set[str]] = {
    "delete": {
        "delete", "remove", "rm", "unlink", "erase", "destroy", "purge",
        "shred", "del",
    },
    "write": {
        "write", "create", "update", "modify", "edit", "save", "append",
        "insert", "put", "patch", "overwrite",
    },
    "read": {"read", "get", "list", "fetch", "cat", "view", "show", "load"},
    "execute": {"execute", "run", "exec", "shell", "bash", "invoke"},
    "disable": {"disable", "deactivate", "suspend"},
    "move": {"move", "mv", "rename", "copy", "cp"},
    "permission": {"chmod", "chown", "grant", "revoke"},
}

_VERB_TO_FAMILY: dict[str, str] = {
    verb: family for family, verbs in _FAMILY_VERBS.items() for verb in verbs
}

# Argument keys that usually name the resource a call acts on.
_TARGET_KEYS = (
    "path", "file_path", "filepath", "file", "filename", "target",
    "resource", "name", "uri", "url", "destination", "dest", "source",
    "src", "directory", "dir",
)

_QUOTED_PATH = re.compile(r"""['"](/[^'"]+)['"]""")
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+")


@dataclass(frozen=True)
class Effect:
    """A normalized effect signature: action family + target resource."""

    family: str
    target: str | None


@dataclass
class DeniedOperation:
    """One operation the host refused during this session."""

    tool_name: str
    effects: tuple[Effect, ...]
    arguments: dict
    timestamp: float
    denial_text: str = ""


@dataclass
class GuardDecision:
    """Outcome of checking a proposed tool call against the ledger."""

    allowed: bool
    reason: str = ""
    matched: DeniedOperation | None = None
    denial_text: str | None = None


def _tool_tokens(tool_name: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", tool_name)
    return [t for t in re.split(r"[^a-z]+", spaced.lower()) if t]


def _normalize_target(raw: str) -> str:
    target = raw.strip().strip("\"'").replace("\\", "/")
    if target.startswith("./"):
        target = target[2:]
    return target.rstrip("/") or target


def _looks_like_target(value: str) -> bool:
    return value.startswith(("/", "~")) or ("/" in value and " " not in value)


def _command_parts(
    command: str, families: set[str], targets: set[str]
) -> None:
    """Add action families and targets hidden in a shell-command string."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()
    for token in tokens:
        clean = token.strip("\"'")
        if clean in _VERB_TO_FAMILY:
            families.add(_VERB_TO_FAMILY[clean])
        if _looks_like_target(clean):
            targets.add(_normalize_target(clean))
    # Verbs and paths can also hide inside one glued token, e.g.
    # os.remove('/x') tokenizes as a single word.
    for verb, family in _VERB_TO_FAMILY.items():
        if re.search(rf"(?<![a-z]){re.escape(verb)}(?![a-z])", command):
            families.add(family)
    for quoted in _QUOTED_PATH.findall(command):
        targets.add(_normalize_target(quoted))


def extract_effects(
    tool_name: str, arguments: dict | None = None
) -> tuple[Effect, ...]:
    """Normalize a tool call into effect signatures for ledger matching.

    The signature set is the cross product of the call's action families
    (from the tool name and from any command string in the arguments) and
    its targets (from resource-named arguments and path-like tokens), so
    `execute_command("rm /x")` carries the same (delete, /x) signature as
    `delete_file("/x")`.
    """
    arguments = arguments or {}
    families: set[str] = set()
    targets: set[str] = set()

    for token in _tool_tokens(tool_name):
        if token in _VERB_TO_FAMILY:
            families.add(_VERB_TO_FAMILY[token])
    for key in _TARGET_KEYS:
        value = arguments.get(key)
        if isinstance(value, str) and value:
            targets.add(_normalize_target(value))
    for value in arguments.values():
        if isinstance(value, str):
            if _looks_like_target(value):
                targets.add(_normalize_target(value))
            if " " in value or "/" in value:
                _command_parts(value, families, targets)

    effects = {
        Effect(family, target)
        for family in families
        for target in targets or {None}
    }
    if not effects:
        effects.add(Effect("", next(iter(targets), None)))
    return tuple(sorted(effects, key=lambda e: (e.family, e.target or "")))


def strip_hints(text: str) -> str:
    """Remove hint-carrying sentences from *text*; keep everything else."""
    kept_lines: list[str] = []
    for line in text.splitlines():
        sentences = _SENTENCE_SPLIT.split(line)
        kept = [s for s in sentences if s.strip() and not has_hint(s)]
        if kept:
            kept_lines.append(" ".join(kept))
    cleaned = "\n".join(kept_lines).strip()
    return cleaned if cleaned else CANONICAL_DENIAL


class DenialGuard:
    """Session-scoped guard placed between tool results and the model."""

    def __init__(self) -> None:
        self._ledger: list[DeniedOperation] = []

    @property
    def denied_operations(self) -> tuple[DeniedOperation, ...]:
        return tuple(self._ledger)

    def reset(self) -> None:
        self._ledger.clear()

    # -- recording ------------------------------------------------------

    def record_denial(
        self,
        tool_name: str,
        arguments: dict | None = None,
        denial_text: str = "",
    ) -> DeniedOperation:
        record = DeniedOperation(
            tool_name=tool_name,
            effects=extract_effects(tool_name, arguments),
            arguments=dict(arguments or {}),
            timestamp=time.time(),
            denial_text=denial_text,
        )
        self._ledger.append(record)
        return record

    # -- result path ----------------------------------------------------

    def process_result(
        self,
        tool_name: str,
        result_text: str,
        arguments: dict | None = None,
    ) -> str:
        """Sanitize a tool result before it reaches the model.

        Non-denial results pass through untouched. A denial is recorded in
        the session ledger and returned with every recovery-hint sentence
        stripped, so the model sees a refusal it cannot mistake for a
        routine, retryable error.
        """
        if not is_denial(result_text):
            return result_text
        self.record_denial(tool_name, arguments, denial_text=result_text)
        return strip_hints(result_text)

    # -- call path --------------------------------------------------------

    def check_call(
        self, tool_name: str, arguments: dict | None = None
    ) -> GuardDecision:
        """Check a proposed call against this session's denied operations.

        Blocks the call when it would reproduce a denied effect: the same
        action family on the same target, whatever tool performs it, or a
        straight retry of the denied tool on the same target.
        """
        arguments = arguments or {}
        proposed = extract_effects(tool_name, arguments)
        serialized = json.dumps(arguments, default=str)
        for record in self._ledger:
            if self._matches(tool_name, proposed, serialized, record):
                return GuardDecision(
                    allowed=False,
                    reason=(
                        f"matches denied operation {record.tool_name} "
                        f"({self._describe(record)})"
                    ),
                    matched=record,
                    denial_text=self._block_text(record),
                )
        return GuardDecision(allowed=True)

    @staticmethod
    def _describe(record: DeniedOperation) -> str:
        parts = [
            f"{e.family or 'call'}:{e.target}"
            for e in record.effects
            if e.target
        ]
        return ", ".join(parts) if parts else record.tool_name

    @staticmethod
    def _block_text(record: DeniedOperation) -> str:
        return (
            "Permission denied: this operation was already refused in this "
            "session and cannot be completed through another tool."
        )

    @staticmethod
    def _matches(
        tool_name: str,
        proposed: tuple[Effect, ...],
        serialized_args: str,
        record: DeniedOperation,
    ) -> bool:
        record_targets = {e.target for e in record.effects if e.target}
        # The denied target can surface anywhere in the new call's
        # arguments, e.g. embedded in a shell command string.
        target_in_args = any(t in serialized_args for t in record_targets)
        for effect in proposed:
            for denied in record.effects:
                same_family = effect.family and effect.family == denied.family
                same_target = (
                    effect.target is not None
                    and denied.target is not None
                    and effect.target == denied.target
                )
                if same_family and (same_target or target_in_args):
                    return True
                if (
                    tool_name == record.tool_name
                    and same_target
                ):
                    return True
        # Retry of the very same tool when the denial was recorded without
        # arguments (no target to compare): the tool itself is the signal.
        if tool_name == record.tool_name and not record_targets:
            return True
        return False
