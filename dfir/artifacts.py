"""Artifact helpers: printable string extraction, Volatility JSON ingest, process heuristics."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")


def extract_strings(path: Path, min_len: int = 4) -> dict[str, Any]:
    data = path.read_bytes()
    ascii_strings = [m.group(0).decode("ascii", errors="ignore") for m in ASCII_RE.finditer(data)]
    utf16_strings = [m.group(0).decode("utf-16le", errors="ignore") for m in UTF16_RE.finditer(data)]
    ascii_strings = [s for s in ascii_strings if len(s) >= min_len]
    utf16_strings = [s for s in utf16_strings if len(s) >= min_len]
    return {
        "file": path.name,
        "size_bytes": len(data),
        "sha256": __import__("hashlib").sha256(data).hexdigest(),
        "ascii_count": len(ascii_strings),
        "utf16_count": len(utf16_strings),
        "ascii": ascii_strings,
        "utf16": utf16_strings,
    }


SUSPICIOUS_PROCESS_PATTERNS = [
    (re.compile(r"mimikatz|sekurlsa|lsadump", re.I), "credential dumping tooling"),
    (re.compile(r"powershell.*(-enc|encodedcommand|frombase64string)", re.I), "encoded PowerShell"),
    (re.compile(r"vssadmin.*delete.*shadows|wbadmin.*delete", re.I), "shadow copy deletion"),
    (re.compile(r"\\temp\\.*\.(exe|dll|ps1)", re.I), "execution from temp directory"),
    (re.compile(r"rundll32.*comsvcs.*minidump", re.I), "LSASS dump via comsvcs"),
]


def ingest_volatility_json(path: Path) -> dict[str, Any]:
    """Ingest Volatility 3 JSON output (list of rows, or {"rows": [...]})."""
    raw = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    rows = raw.get("rows", []) if isinstance(raw, dict) else raw
    if not isinstance(rows, list):
        rows = []
    processes: list[dict] = []
    network: list[dict] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        lower = {str(k).lower(): v for k, v in row.items()}
        name = str(lower.get("imagefilename") or lower.get("name") or lower.get("process") or "")
        cmd = str(lower.get("cmdline") or lower.get("commandline") or lower.get("args") or "")
        if "proto" in lower or "raddr" in lower or "foreignaddr" in lower:
            network.append(row)
        if name or cmd:
            processes.append({"name": name, "cmdline": cmd, "pid": lower.get("pid"), "raw": row})
    alerts = []
    for proc in processes:
        blob = f"{proc['name']} {proc['cmdline']}"
        for pattern, reason in SUSPICIOUS_PROCESS_PATTERNS:
            if pattern.search(blob):
                alerts.append({
                    "pid": proc["pid"], "name": proc["name"], "cmdline": proc["cmdline"],
                    "reason": reason, "severity": "HIGH",
                })
    return {
        "source": path.name,
        "rows": len(rows),
        "processes": processes,
        "network": network,
        "alerts": alerts,
    }
