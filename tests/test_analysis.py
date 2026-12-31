from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfir.artifacts import extract_strings, ingest_volatility_json
from dfir.case import Case
from dfir.custody import append_custody, verify_custody_chain, verify_manifest, write_manifest
from dfir.yaralite import parse_rules, scan_bytes, load_rules


RULES = r'''
rule Ransomware_Generic {
  meta:
    author = "harshdeep"
    severity = "high"
  strings:
    $a = "vssadmin delete shadows" nocase
    $b = "mimikatz" nocase
    $c = "Your files have been encrypted" nocase
  condition:
    2 of them
}

rule Single_Indicator {
  strings:
    $x = "sekurlsa::logonpasswords" nocase
  condition:
    $x
}
'''


def test_yaralite_rules():
    rules = parse_rules(RULES)
    assert len(rules) == 2
    data = b"Mimikatz sekurlsa::logonpasswords vssadmin delete shadows /all"
    matches = scan_bytes(data, rules)
    names = {m["rule"] for m in matches}
    assert names == {"Ransomware_Generic", "Single_Indicator"}
    assert scan_bytes(b"benign document", rules) == []


def test_yaralite_all_and_wide():
    rules = parse_rules('rule WideTest { strings: $a = "malware" wide condition: all of them }')
    assert scan_bytes("malware".encode("utf-16le"), rules)
    assert not scan_bytes(b"malware", rules)


def test_strings_and_binary_evidence(tmp_path):
    blob = "evil.example.com ".encode() + "powershell -enc AAAA".encode("utf-16le") + b"\x00\x01"
    p = tmp_path / "mem.raw"
    p.write_bytes(blob)
    info = extract_strings(p)
    assert any("evil.example.com" in s for s in info["ascii"])
    assert any("powershell" in s for s in info["utf16"])
    assert len(info["sha256"]) == 64


def test_volatility_ingest(tmp_path):
    rows = [
        {"PID": 4, "ImageFileName": "System", "CmdLine": ""},
        {"PID": 1234, "ImageFileName": "powershell.exe", "CmdLine": "powershell -enc SQBFAFgA"},
        {"PID": 2222, "ImageFileName": "rundll32.exe", "CmdLine": "rundll32 comsvcs.dll, MiniDump 624 lsass.dmp full"},
        {"Proto": "TCP", "LocalAddr": "10.0.0.5", "ForeignAddr": "203.0.113.99", "ForeignPort": 4444},
    ]
    p = tmp_path / "pslist.json"
    p.write_text(json.dumps(rows))
    result = ingest_volatility_json(p)
    assert result["rows"] == 4
    assert len(result["processes"]) == 3
    assert len(result["network"]) == 1
    reasons = {a["reason"] for a in result["alerts"]}
    assert "encoded PowerShell" in reasons
    assert "LSASS dump via comsvcs" in reasons


def test_manifest_tamper_detection(tmp_path):
    evidence = tmp_path / "ev"
    evidence.mkdir()
    (evidence / "a.bin").write_bytes(b"original")
    manifest = tmp_path / "manifest.json"
    write_manifest(evidence, manifest)
    assert verify_manifest(evidence, manifest)["ok"]
    (evidence / "a.bin").write_bytes(b"tampered")
    result = verify_manifest(evidence, manifest)
    assert not result["ok"] and result["changed"] == ["a.bin"]


def test_custody_hash_chain(tmp_path):
    log = tmp_path / "custody.jsonl"
    append_custody(log, "case_init", "alice", note="sealed")
    append_custody(log, "extract", "analyst", note="iocs")
    assert verify_custody_chain(log)["ok"]
    lines = log.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["note"] = "edited"
    lines[1] = json.dumps(entry)
    log.write_text("\n".join(lines) + "\n")
    assert not verify_custody_chain(log)["ok"]


def test_full_case_workflow(tmp_path):
    case_root = tmp_path / "case"
    case = Case(case_root)
    # synthetic evidence: binary with strings + CSV timeline + zeek
    (case.evidence / "memory-sample.raw").write_bytes(
        b"MZ\x90\x00 mimikatz sekurlsa::logonpasswords vssadmin delete shadows evil.example.com 203.0.113.99 "
        + "powershell -enc AAAA".encode("utf-16le")
    )
    (case.evidence / "events.csv").write_text("Timestamp,Image,CommandLine\n2026-12-27 10:00:00,powershell.exe,powershell -enc AAAA\n")
    case.init("tester")
    payload = case.extract()
    assert payload["iocs"]["count"] >= 2
    assert case.timeline()
    rules_path = tmp_path / "rules.yar"
    rules_path.write_text(RULES)
    yara_results = case.yara(rules_path)
    assert any(r["matches"] for r in yara_results)
    vol_json = tmp_path / "vol.json"
    vol_json.write_text(json.dumps([{"PID": 7, "ImageFileName": "mimikatz.exe", "CmdLine": "mimikatz sekurlsa"}]))
    vol = case.volatility(vol_json)
    assert vol["alerts"]
    assert case.verify()["ok"]
    report = case.report().read_text()
    assert "DFIR Case Report" in report and "mimikatz" in report.lower()
    case.add_custody("handoff", "tester", note="report delivered")
    assert verify_custody_chain(case.custody)["ok"]
