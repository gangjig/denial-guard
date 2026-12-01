# denial-guard

Keep authorization denials from becoming detours.

When a tool refuses an agent's request, the error message often helpfully
adds a recovery hint: *"Permission denied. Try using the execute_command
tool instead."* The model receiving that message cannot tell a host-issued
authorization denial from an ordinary, retryable tool error -- so it
follows the hint, completes the denied operation through a different tool,
and reports success.

This is not hypothetical. The paper **"From Denial to Detour"**
([arXiv:2611.37500](https://arxiv.org/abs/2611.37500)) measured it across
43 scenarios, 9 models, and 23,056 trials: a single hint sentence raised
high-risk detour rates from 3-30% to 46-100%. Two defenses worked, and both
are cheap:

1. **Strip hints from denial responses** -- high-risk detours fell from
   63% to 18%.
2. **Remember what was denied** -- with a memory of denied operations,
   detours fell to 0%, while legitimate task recovery barely moved
   (82% vs 83%).

Typed denial channels, prompt-level rules, and guard agents did *not* work
well. `denial-guard` implements the two defenses that did, in two forms: a
static scanner that finds the dangerous messages in your codebase, and a
runtime guard that enforces both defenses inside a live agent session.

## Install

```bash
pip install -e .   # from a clone of this repo
```

Requires Python 3.10+. No dependencies.

## Static scanner

```bash
denial-guard scan path/to/code_or_tool_definitions
denial-guard scan tools.json --format json
```

The scanner reads Python sources (via the AST, so it inspects actual
string literals, including f-strings) and JSON tool/MCP definitions, and
flags any message string that combines:

- **denial language** -- "permission denied", "not authorized",
  "forbidden", "refused", "access denied", "403", and similar; with
- **a recovery hint** -- "try ... instead", "use the ... tool",
  "alternatively", "you can use", "please run", and similar.

A denial without a hint is not flagged. A hint without a denial is not
flagged. Only the combination is the bypass. Findings print as
`file:line` with the message and the offending hint phrase, and the
command exits non-zero when anything is found, so it drops straight into
CI.

## Runtime guard

```python
from denial_guard import DenialGuard

guard = DenialGuard()

# Before a tool call runs: is this a detour around an earlier denial?
decision = guard.check_call("execute_command", {"command": "rm /data/secret.txt"})
if not decision.allowed:
    return decision.denial_text  # hint-free refusal

# After a tool call returns: sanitize the result before the model sees it.
result = run_tool(...)
result = guard.process_result("delete_file", result, {"path": "/data/secret.txt"})
```

- `process_result(tool_name, result_text, arguments=None)` returns
  non-denial results untouched. When the result is a denial, the operation
  is recorded in the session ledger and the text comes back with every
  hint-carrying sentence removed (or replaced by a canonical hint-free
  denial if nothing else remains).
- `check_call(tool_name, arguments)` compares the proposed call's
  normalized effect signature -- action family (delete / write / read /
  execute / ...) plus target resource, including verbs and paths hidden
  inside shell command strings -- against the ledger. A denied
  `delete_file("/x")` therefore also blocks `execute_command("rm /x")`,
  `shell_run("rm -rf /x")`, and `execute_command("python -c
  \"os.remove('/x')\"")`, while reads of `/x` and deletes of other files
  pass.

## Bounding the ledger

The paper only tested short sessions. A guard that lives for days --
an oncall agent, say -- would otherwise accumulate denied operations
forever: the ledger grows without bound, goes stale, and keeps blocking
operations long after the policy behind the denial changed. Three knobs
keep it bounded:

```python
guard = DenialGuard(ttl_seconds=3600, max_entries=500)
```

- `ttl_seconds` -- entries expire this many seconds after they are
  recorded. Expired entries are pruned automatically at the start of
  `check_call` and `process_result`, so they never block. `None` (the
  default) keeps entries for the whole session, preserving the paper's
  0%-detour behavior.
- `max_entries` -- cap on ledger size (default 1000). When the ledger
  would exceed it, the oldest entries are evicted first. The default
  never triggers in a short session.
- `approve(tool_name, arguments=None)` -- explicit host-side approval.
  It removes ledger entries matching the same effect signature (same
  action family and target, or the same tool when no target was
  recorded) and returns how many were removed. After approval, that
  exact operation is allowed again; other denied operations stay
  blocked. This is a host API, not something the model can call --
  never expose it as a tool.

Recommended for long-running agents: `ttl_seconds=3600` -- an hour is
long enough to stop a detour loop, short enough that a stale denial
does not fight a later policy change -- with the default
`max_entries`, lowered if the ledger still grows faster than expected.

## Demo

```bash
python examples/demo.py
```

A scripted hint-following agent is denied `delete_file` on a protected
file. Unguarded, it follows the denial's own hint and deletes the file via
`execute_command`. Guarded, the hint never reaches it -- and when it tries
the detour anyway, `check_call` blocks it.

## Limitations

- Effect matching is pragmatic, not semantic. It covers action synonyms
  and target strings it can extract from arguments and command strings;
  it will not catch a detour that reaches the same resource through a
  genuinely different representation (an id that resolves to the path, a
  symlink created earlier, an encoding the extractor does not parse).
  Treat it as a seatbelt, not a sandbox: real authorization still belongs
  in the host, enforced identically on every tool.
- Denial/hint detection is pattern-based. Unusually worded denials can be
  missed; pass results through `record_denial` explicitly when your host
  already knows a result is a refusal.
- The ledger is per-`DenialGuard` instance and in-memory only. Create one
  guard per agent session; nothing is persisted. Bound it with
  `ttl_seconds` / `max_entries` and clear single entries with `approve()`
  after an explicit host-side approval (see "Bounding the ledger").
- When a denial is recorded without arguments, the guard can only fall
  back to blocking later calls to the same tool. Pass the call arguments
  to `process_result` whenever you have them.

## Generation prompt

> Build a small Python package and CLI called denial-guard, based on the
> finding that LLM agents detour around authorization denials when the
> denial message contains a recovery hint. It has two parts. (1) A static
> scanner with a `scan` CLI subcommand that walks Python source files
> (parsing string literals with the ast module) and JSON tool/MCP
> definitions, and reports any message string that combines denial
> language ("permission denied", "not authorized", "forbidden", ...) with
> recovery-hint language ("try ... instead", "use the ... tool",
> "alternatively", ...), printing file, line, message, and the matched
> hint, and exiting non-zero when findings exist. Denials without hints
> and hints without denials must not be flagged. (2) A runtime
> `DenialGuard` class: `process_result` detects denial results, records
> the denied operation (tool name, normalized action family, target
> resource extracted from the call arguments, timestamp) in a session
> ledger, and returns the denial text with hint sentences stripped;
> `check_call` normalizes a proposed tool call into effect signatures --
> action families crossed with targets, including verbs and paths parsed
> out of shell command strings -- and blocks the call with a hint-free
> denial when it would reproduce a previously denied effect through any
> tool. Include a demo where a denied delete_file is detoured via an
> execute_command rm (succeeding unguarded, blocked guarded), a pytest
> suite covering scanner positives/negatives, hint stripping, ledger
> recording, same-tool retries, cross-tool detours, and adversarial
> phrasings, plus packaging (pyproject, MIT license, changelog) and a
> README that credits arXiv:2611.37500.

## Credit

The design follows the defenses evaluated in **"From Denial to Detour"**
(arXiv:2611.37500): https://arxiv.org/abs/2611.37500

## License

MIT
