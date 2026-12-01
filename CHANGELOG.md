# Changelog

## 0.2.0 - 2026-12-01

Bounded ledger for long-running agents.

- `DenialGuard` accepts `ttl_seconds` and `max_entries`: ledger entries
  expire after the TTL (pruned automatically at the start of `check_call`
  and `process_result`) and the ledger is capped at `max_entries` entries
  with oldest-first eviction. Defaults (`ttl_seconds=None`,
  `max_entries=1000`) preserve the 0.1.0 session-scoped behavior.
- New `approve(tool_name, arguments=None)` host API: removes ledger
  entries matching an operation's effect signature and returns how many
  were removed, so an explicit host-side approval unblocks that exact
  operation while other denials stay blocked.
- New `prune_expired(now=None)`: drops expired entries and returns how
  many were dropped. `DeniedOperation` gains an `expires_at` timestamp
  (None when no TTL is configured).

## 0.1.0 - 2026-12-01

Initial release.

- Static scanner (`denial-guard scan <path>`): finds denial/authorization
  error messages in Python sources and JSON tool/MCP definitions that also
  carry a recovery hint, and reports file, line, message, and hint phrase.
  Exits non-zero when findings exist.
- Runtime guard (`DenialGuard`): strips hint sentences from denial results
  before they reach the model, records denied operations in a session
  ledger, and blocks later calls that would reproduce a denied effect --
  same action family, same target -- through any tool.
- Demo (`examples/demo.py`): a denied `delete_file` and an attempted
  `execute_command rm` detour, shown first unguarded (the file is deleted)
  and then guarded (the detour is blocked).
