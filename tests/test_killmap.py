"""killmap tests: guard coverage, dead guards, exit gate."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from killmap import audit_data, passes, render_json, render_text  # noqa: E402


def cfg(site):
    return {"guards": ["require_approval"], "tools": [{"name": "shell", "call_sites": [site]}]}


def guarded():
    return dict(file="a.py", line=12, destructive=True, guard="require_approval",
                confirm=True, timeout=True, code="shell.rm('/tmp')")


def test_clean_guarded_call():
    report = audit_data(cfg(guarded()))
    assert not report.findings
    assert report.coverage == 1.0


def test_missing_guard():
    site = guarded()
    site["guard"] = ""
    report = audit_data(cfg(site))
    assert "KM001" in {f.rule for f in report.findings}
    assert report.coverage == 0.0


def test_missing_confirm():
    site = guarded()
    site["confirm"] = False
    report = audit_data(cfg(site))
    assert "KM002" in {f.rule for f in report.findings}


def test_missing_timeout():
    site = guarded()
    site["timeout"] = False
    report = audit_data(cfg(site))
    assert "KM003" in {f.rule for f in report.findings}


def test_dead_guard():
    data = cfg(guarded())
    data["guards"] = ["require_approval", "unused_guard"]
    report = audit_data(data)
    assert "KM004" in {f.rule for f in report.findings}


def test_tool_without_call_sites():
    report = audit_data({"guards": [], "tools": [{"name": "ghost", "call_sites": []}]})
    assert "KM005" in {f.rule for f in report.findings}


def test_coverage_is_per_call_site():
    report = audit_data({"guards": ["require_approval"], "tools": [{"name": "shell", "call_sites": [
        guarded(), dict(file="b.py", line=2, destructive=True, guard="", confirm=True, timeout=True)]}]})
    assert report.destructive_calls == 2 and report.guarded_calls == 1
    assert report.coverage == 0.5


def test_text_json_and_gate():
    site = guarded()
    site["guard"] = ""
    report = audit_data(cfg(site))
    payload = json.loads(render_json(report))
    assert [f["rule"] for f in payload["findings"]] == [f.rule for f in report.sorted()]
    assert all(f.rule in render_text(report) for f in report.findings)
    assert not passes(report, "critical")

def test_missing_input_exits_two(tmp_path):
    import importlib
    cli = importlib.import_module("killmap.__main__")
    assert cli.main(['--manifest', str(tmp_path / "missing-input")]) == 2
