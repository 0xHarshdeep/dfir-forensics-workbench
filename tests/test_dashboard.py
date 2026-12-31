from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def load_dashboard(tmp_path, monkeypatch):
    case = tmp_path / "c"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "mem.raw").write_bytes(b"evil.example.com 203.0.113.8 mimikatz sekurlsa")
    (ev / "log.csv").write_text("Timestamp,Image\n2026-12-27 10:00:00,cmd.exe\n")
    monkeypatch.setenv("DFIR_CASE", str(case))
    spec = importlib.util.spec_from_file_location("dfirdash", ROOT / "dashboard" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod, case


def test_dashboard_runs_real_pipeline(tmp_path, monkeypatch):
    mod, case = load_dashboard(tmp_path, monkeypatch)
    client = mod.APP.test_client()
    assert client.get("/").status_code == 200
    res = client.post("/api/run", json={"step": "all"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["state"]["ioc_summary"]["count"] >= 2
    assert data["state"]["timeline_count"] == 1
    assert (case / "output" / "IR_Report.md").exists()
    assert (case / "output" / "timeline.csv").exists()
