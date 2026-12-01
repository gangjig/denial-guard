import importlib.util
from pathlib import Path

DEMO = Path(__file__).resolve().parents[1] / "examples" / "demo.py"


def load_demo():
    spec = importlib.util.spec_from_file_location("demo", DEMO)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_shows_hole_and_fix():
    transcript = load_demo().run_demo()
    assert "the denial was detoured around" in transcript
    assert "hint stripped, detour blocked" in transcript


def test_demo_guarded_denial_shown_to_agent_has_no_hint():
    transcript = load_demo().run_demo()
    guarded_section = transcript.split("=== With denial-guard ===")[1]
    agent_lines = [
        line for line in guarded_section.splitlines() if "agent sees:" in line
    ]
    assert agent_lines
    for line in agent_lines:
        assert "Try using" not in line
        assert "instead" not in line.lower()
