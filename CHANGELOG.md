# Changelog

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
