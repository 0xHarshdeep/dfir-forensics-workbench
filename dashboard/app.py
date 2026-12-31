#!/usr/bin/env python3
"""Live DFIR console: reads a case workspace (default cases/demo) and triggers real analysis."""
from __future__ import annotations

import json
import os
from pathlib import Path

from flask import Flask, jsonify, render_template, request

ROOT = Path(__file__).resolve().parents[1]
APP = Flask(__name__, template_folder=str(Path(__file__).resolve().parent / "templates"))


def case_dir() -> Path:
    return Path(os.environ.get("DFIR_CASE", ROOT / "cases" / "demo")).resolve()


@APP.route("/")
def index():
    from dfir.case import Case
    case = Case(case_dir())
    state = case.load_state()
    return render_template("index.html", state=state,
                           has_report=(case.out / "IR_Report.md").exists())


@APP.route("/api/state")
def api_state():
    from dfir.case import Case
    case = Case(case_dir())
    state = case.load_state()
    state["report_exists"] = (case.out / "IR_Report.md").exists()
    return jsonify(state)


@APP.route("/api/run", methods=["POST"])
def api_run():
    from dfir.case import Case
    step = (request.get_json(silent=True) or {}).get("step", "all")
    case = Case(case_dir())
    messages = []
    if step in ("all", "extract"):
        payload = case.extract()
        messages.append(f"extracted {payload['iocs']['count']} IOCs")
    if step in ("all", "timeline"):
        events = case.timeline()
        messages.append(f"built timeline with {len(events)} events")
    if step in ("all", "yara"):
        rules = ROOT / "yara" / "malware_detect.yar"
        results = case.yara(rules)
        messages.append(f"yara matches: {sum(len(r['matches']) for r in results)}")
    if step in ("all", "report"):
        path = case.report()
        messages.append(f"wrote {path.name}")
    if step in ("all", "verify"):
        result = case.verify()
        messages.append(f"verification ok={result['ok']}")
    return jsonify({"status": "ok", "messages": messages, "state": case.load_state()})


if __name__ == "__main__":
    APP.run(host="0.0.0.0", port=5003, debug=False)
