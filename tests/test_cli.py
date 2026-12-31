from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfir.cli import main


def test_cli_end_to_end(tmp_path, capsys):
    case = tmp_path / "case"
    ev = case / "evidence"
    ev.mkdir(parents=True)
    (ev / "mem.raw").write_bytes(b"evil.example.com 203.0.113.9 mimikatz sekurlsa")
    (ev / "events.csv").write_text("Timestamp,Image\n2026-12-27 10:00:00,cmd.exe\n")

    with pytest.raises(SystemExit) as exc:
        main(["--case", str(case), "init"])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as exc:
        main(["--case", str(case), "extract", "--no-stix"])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as exc:
        main(["--case", str(case), "timeline"])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as exc:
        main(["--case", str(case), "yara", "--rules", str(ROOT / "yara/malware_detect.yar")])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as exc:
        main(["--case", str(case), "report"])
    assert exc.value.code == 0
    with pytest.raises(SystemExit) as exc:
        main(["--case", str(case), "verify"])
    assert exc.value.code == 0
    state = json.loads((case / "output/state.json").read_text())
    assert state["ioc_summary"]["count"] >= 2
    assert (case / "output/IR_Report.md").exists()
    assert (case / "output/timeline.csv").exists()
