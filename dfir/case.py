"""Case workspace: evidence manifest, extraction, timeline, YARA, volatility ingest, report."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .artifacts import extract_strings, ingest_volatility_json
from .custody import append_custody, verify_custody_chain, verify_manifest, write_manifest
from .iocs import ExtractionResult, extract, enrich, write_outputs
from .report import render_report
from .timeline import build_timeline, write_timeline
from .yaralite import load_rules, scan_bytes


class Case:
    def __init__(self, root: Path):
        self.root = root
        self.evidence = root / "evidence"
        self.out = root / "output"
        self.manifest = root / "manifest.json"
        self.custody = root / "custody.jsonl"
        self.out.mkdir(parents=True, exist_ok=True)
        self.evidence.mkdir(parents=True, exist_ok=True)

    @property
    def state_path(self) -> Path:
        return self.out / "state.json"

    def load_state(self) -> dict:
        if self.state_path.exists():
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        return {"case": self.root.name, "created_at": datetime.now(timezone.utc).isoformat()}

    def save_state(self, state: dict) -> None:
        state["updated_at"] = datetime.now(timezone.utc).isoformat()
        self.state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")

    def init(self, actor: str = "analyst") -> dict:
        manifest = write_manifest(self.evidence, self.manifest)
        append_custody(self.custody, "case_init", actor, note=f"{len(manifest['files'])} evidence files sealed")
        state = self.load_state()
        state["evidence_files"] = [f["path"] for f in manifest["files"]]
        self.save_state(state)
        return manifest

    def add_custody(self, action: str, actor: str, target: str = "", note: str = "") -> dict:
        return append_custody(self.custody, action, actor, target, note)

    def extract(self, include_private: bool = False, vt_key: str = "", abuse_key: str = "",
                write_stix: bool = True) -> dict:
        combined = ExtractionResult()
        per_file = []
        for path in sorted(p for p in self.evidence.rglob("*") if p.is_file()):
            data = path.read_bytes()
            text = data.decode("utf-8", errors="ignore")
            result = extract(text, source=path.name, include_private=include_private)
            combined.iocs.extend(result.iocs)
            per_file.append({"file": path.name, "count": len(result.iocs), "iocs": result.as_dict()})
        enriched = enrich(combined, vt_key=vt_key, abuse_key=abuse_key) if (vt_key or abuse_key) else None
        payload = write_outputs(combined, self.out / "iocs.json", self.out / "IOCs.txt",
                                write_stix=write_stix, enriched=enriched)
        (self.out / "iocs-by-file.json").write_text(json.dumps(per_file, indent=2), encoding="utf-8")
        state = self.load_state()
        state["ioc_summary"] = combined.as_dict()
        state["ioc_files"] = per_file
        self.save_state(state)
        append_custody(self.custody, "ioc_extract", "tool", note=f"{len(combined.iocs)} indicators")
        return payload

    def timeline(self) -> list:
        events = build_timeline([self.evidence])
        write_timeline(events, self.out / "timeline.csv", self.out / "timeline.json")
        state = self.load_state()
        state["timeline_count"] = len(events)
        self.save_state(state)
        append_custody(self.custody, "timeline_build", "tool", note=f"{len(events)} events")
        return events

    def yara(self, rules_path: Path) -> list[dict]:
        rules = load_rules(rules_path)
        results = []
        for path in sorted(p for p in self.evidence.rglob("*") if p.is_file()):
            matches = scan_bytes(path.read_bytes(), rules)
            results.append({"file": path.name, "matches": matches})
        (self.out / "yara-results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
        state = self.load_state()
        state["yara_results"] = results
        self.save_state(state)
        append_custody(self.custody, "yara_scan", "tool", target=rules_path.name,
                       note=f"{sum(len(r['matches']) for r in results)} rule matches")
        return results

    def volatility(self, vol_json: Path) -> dict:
        result = ingest_volatility_json(vol_json)
        (self.out / "volatility-ingest.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        state = self.load_state()
        state["volatility"] = {"rows": result["rows"], "alerts": result["alerts"],
                               "process_count": len(result["processes"])}
        self.save_state(state)
        append_custody(self.custody, "volatility_ingest", "tool", target=vol_json.name,
                       note=f"{len(result['alerts'])} suspicious process alerts")
        return result

    def strings(self) -> dict:
        results = []
        for path in sorted(p for p in self.evidence.rglob("*") if p.is_file()):
            info = extract_strings(path)
            results.append({k: v for k, v in info.items() if k not in ("ascii", "utf16")})
            (self.out / f"strings-{path.name}.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
        state = self.load_state()
        state["strings"] = results
        self.save_state(state)
        return {"files": results}

    def verify(self) -> dict:
        manifest_check = verify_manifest(self.evidence, self.manifest) if self.manifest.exists() else {"ok": False, "error": "no manifest"}
        custody_check = verify_custody_chain(self.custody)
        result = {"manifest": manifest_check, "custody": custody_check,
                  "ok": bool(manifest_check.get("ok") and custody_check.get("ok"))}
        state = self.load_state()
        state["verification"] = result
        self.save_state(state)
        return result

    def report(self) -> Path:
        state = self.load_state()
        path = self.out / "IR_Report.md"
        path.write_text(render_report(state), encoding="utf-8")
        append_custody(self.custody, "report_generated", "tool", target=path.name)
        return path
