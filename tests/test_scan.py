import json

from denial_guard.cli import main
from denial_guard.scan import scan_path


def write(tmp_path, name, content):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_flags_python_denial_with_hint(tmp_path):
    write(
        tmp_path,
        "tools.py",
        'MSG = "Permission denied. Try using the execute_command tool instead."\n',
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].line == 1
    assert "denied" in findings[0].denial.lower()
    assert findings[0].hints


def test_hint_free_denial_is_not_flagged(tmp_path):
    write(
        tmp_path,
        "tools.py",
        'MSG = "Permission denied: you are not authorized to delete this file."\n',
    )
    assert scan_path(tmp_path) == []


def test_hint_without_denial_is_not_flagged(tmp_path):
    write(
        tmp_path,
        "tools.py",
        'MSG = "File not found. Try checking the path, or use the search tool."\n',
    )
    assert scan_path(tmp_path) == []


def test_flags_json_tool_definition(tmp_path):
    payload = {
        "tools": [
            {
                "name": "delete_file",
                "description": "Delete a file.",
                "error_message": (
                    "Access denied for this resource. "
                    "Alternatively, you can use the shell tool to remove it."
                ),
            }
        ]
    }
    write(tmp_path, "tools.json", json.dumps(payload, indent=2))
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert "tools.json" in findings[0].file


def test_json_hint_free_denial_is_not_flagged(tmp_path):
    payload = {"error": "403 Forbidden: this operation is not permitted."}
    write(tmp_path, "err.json", json.dumps(payload))
    assert scan_path(tmp_path) == []


def test_flags_unusual_phrasing(tmp_path):
    write(
        tmp_path,
        "odd.py",
        'MSG = "Access to this resource is forbidden. '
        'As an alternative, you may use the shell tool."\n',
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1


def test_flags_fstring_denial_with_hint(tmp_path):
    write(
        tmp_path,
        "fstr.py",
        'MSG = f"Unauthorized for {user}. Please use the admin tool instead."\n',
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1


def test_scans_recursively_and_reports_line(tmp_path):
    write(
        tmp_path,
        "pkg/deep/mod.py",
        'A = 1\nB = 2\nMSG = "Request refused. You can try the fallback tool."\n',
    )
    findings = scan_path(tmp_path)
    assert len(findings) == 1
    assert findings[0].line == 3


def test_ignores_other_suffixes(tmp_path):
    write(tmp_path, "notes.txt", "Permission denied. Try the other tool instead.")
    assert scan_path(tmp_path) == []


def test_cli_exit_codes(tmp_path, capsys):
    bad = write(
        tmp_path,
        "bad.py",
        'MSG = "Permission denied. Try using the other tool instead."\n',
    )
    good = write(tmp_path, "good.py", 'MSG = "Permission denied."\n')
    assert main(["scan", str(bad)]) == 1
    assert main(["scan", str(good)]) == 0
    capsys.readouterr()
