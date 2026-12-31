"""Timeline normaliser: CSV, JSONL, Zeek TSV, EVTX XML and syslog/auditd text."""
from __future__ import annotations

import csv
import io
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

TIME_CANDIDATES = [
    "EventTime", "timestamp", "Timestamp", "ts", "time", "Time", "@timestamp",
    "Created", "Modified", "LastWrite", "LastWriteTime", "Date", "datetime",
    "UtcTime", "SystemTime", "TimeCreated",
]


def parse_timestamp(value: str | int | float | None) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    text = str(value).strip().strip('"')
    if not text:
        return None
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    if re.fullmatch(r"\d{13}", text):
        return datetime.fromtimestamp(int(text) / 1000, tz=timezone.utc)
    normalized = text.replace(" UTC", "+00:00").replace("Z", "+00:00")
    normalized = normalized.replace(" +0000", "+00:00")
    try:
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%m/%d/%Y %H:%M:%S",
                "%Y/%m/%d %H:%M:%S", "%d-%m-%Y %H:%M:%S", "%b %d %Y %H:%M:%S",
                "%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S.%f%z"):
        try:
            dt = datetime.strptime(text, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


@dataclass
class Event:
    timestamp: datetime | None
    source: str
    kind: str
    summary: str
    fields: dict = field(default_factory=dict)

    def to_row(self) -> dict:
        row = {
            "timestamp": self.timestamp.isoformat() if self.timestamp else "",
            "epoch": self.timestamp.timestamp() if self.timestamp else "",
            "source": self.source,
            "kind": self.kind,
            "summary": self.summary,
        }
        for key, value in self.fields.items():
            if key not in row:
                row[key] = value if isinstance(value, (str, int, float)) else json.dumps(value)
        return row


def _event_from_mapping(row: dict, source: str, kind: str) -> Event:
    ts = None
    for candidate in TIME_CANDIDATES:
        if row.get(candidate):
            ts = parse_timestamp(row[candidate])
            if ts:
                break
    if ts is None and row.get("_time"):
        ts = parse_timestamp(row["_time"])
    fields = {k: v for k, v in row.items() if k not in TIME_CANDIDATES}
    # pick a readable summary from common keys
    summary_parts = [str(row[k]) for k in ("Image", "CommandLine", "process", "name", "event", "message", "Description", "User", "host") if row.get(k)]
    summary = " | ".join(summary_parts)[:300] if summary_parts else (str(fields)[:300])
    return Event(ts, source, kind, summary, fields)


def parse_csv_file(path: Path) -> list[Event]:
    events: list[Event] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        events.append(_event_from_mapping(row, path.name, "csv"))
    return events


def parse_jsonl_file(path: Path) -> list[Event]:
    events: list[Event] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            if "Windows" in obj and isinstance(obj["Windows"], dict):
                # Volatility / EVTX JSON wrappers
                inner = obj["Windows"]
                payload = inner.get("System", {})
                payload.update(inner.get("EventData", {}) if isinstance(inner.get("EventData"), dict) else {})
                payload["_wrapper"] = "Windows"
                obj = payload
            events.append(_event_from_mapping(obj, path.name, "jsonl"))
    return events


def parse_zeek_file(path: Path) -> list[Event]:
    events: list[Event] = []
    fields: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            continue
        if not line or line.startswith("#"):
            continue
        values = line.split("\t")
        if not fields or len(values) < len(fields):
            continue
        row = dict(zip(fields, values))
        row = {k: (v.replace("\\x09", " ") if isinstance(v, str) else v) for k, v in row.items()}
        # Zeek epoch column named ts
        if "ts" in row:
            row["EventTime"] = parse_timestamp(row["ts"]).isoformat() if parse_timestamp(row["ts"]) else row["ts"]
        events.append(_event_from_mapping(row, path.name, "zeek"))
    return events


def parse_evtx_xml_file(path: Path) -> list[Event]:
    events: list[Event] = []
    tree = ET.parse(path)
    root = tree.getroot()
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    for evt in root.findall(".//e:Event", ns):
        system = evt.find("e:System", ns)
        if system is None:
            continue
        time_el = system.find("e:TimeCreated", ns)
        ts = parse_timestamp(time_el.attrib.get("SystemTime")) if time_el is not None else None
        event_id_el = system.find("e:EventID", ns)
        event_id = event_id_el.text if event_id_el is not None else ""
        computer_el = system.find("e:Computer", ns)
        computer = computer_el.text if computer_el is not None else ""
        data: dict[str, str] = {"EventID": event_id, "Computer": computer}
        ed = evt.find("e:EventData", ns)
        if ed is not None:
            for item in ed.findall("e:Data", ns):
                data[item.attrib.get("Name", "Data")] = item.text or ""
        summary = " | ".join(str(v) for v in data.values() if v)[:300]
        events.append(Event(ts, path.name, "evtx", summary, data))
    return events


SYSLOG_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+\S+:\s*(?P<msg>.*)$")
AUDIT_RE = re.compile(r"type=(?P<type>\S+)\s+msg=audit\((?P<epoch>\d+(?:\.\d+)?):\d+\):\s*(?P<msg>.*)$")


def parse_text_log(path: Path) -> list[Event]:
    events: list[Event] = []
    current_year = datetime.now(timezone.utc).year
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        match = AUDIT_RE.search(line)
        if match:
            ts = parse_timestamp(float(match.group("epoch")))
            events.append(Event(ts, path.name, "auditd", match.group("msg")[:300],
                                {"audit.type": match.group("type"), "raw": line}))
            continue
        match = SYSLOG_RE.match(line)
        if match:
            ts = parse_timestamp(f"{current_year} {match.group('ts')}")
            events.append(Event(ts, path.name, "syslog", match.group("msg")[:300], {"raw": line}))
    return events


def detect_and_parse(path: Path) -> list[Event]:
    suffix = path.suffix.lower()
    head = path.read_text(encoding="utf-8", errors="ignore")[:4096]
    if "#fields" in head and "#types" in head or head.startswith("#separator"):
        return parse_zeek_file(path)
    if suffix in (".csv", ".tsv"):
        return parse_csv_file(path)
    if suffix in (".jsonl", ".ndjson", ".log"):
        # try jsonl first; fall back to text log
        events = parse_jsonl_file(path)
        if events:
            return events
        return parse_text_log(path)
    if suffix == ".json":
        # Zeek logs sometimes use .log; pure JSON file with list or {"events": [...]}
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError:
            return parse_text_log(path)
        if isinstance(data, list):
            return [_event_from_mapping(item, path.name, "json") for item in data if isinstance(item, dict)]
        if isinstance(data, dict) and isinstance(data.get("events"), list):
            return [_event_from_mapping(item, path.name, "json") for item in data["events"] if isinstance(item, dict)]
        if isinstance(data, dict):
            return [_event_from_mapping(data, path.name, "json")]
        return []
    if suffix in (".xml", ".evtx"):
        try:
            return parse_evtx_xml_file(path)
        except ET.ParseError:
            return []
    if suffix in (".log", ".txt"):
        return parse_text_log(path)
    # Zeek conn.log style detection by content
    head = path.read_text(encoding="utf-8", errors="ignore")[:4096]
    if "#fields" in head:
        return parse_zeek_file(path)
    if path.suffix == "":
        return parse_zeek_file(path)
    return parse_text_log(path)


def merge_events(events: Iterable[Event]) -> list[Event]:
    ordered = sorted(events, key=lambda e: (e.timestamp is None, e.timestamp or datetime.min.replace(tzinfo=timezone.utc)))
    return ordered


def build_timeline(paths: Iterable[Path]) -> list[Event]:
    events: list[Event] = []
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and child.suffix.lower() not in (".raw", ".dmp", ".vmem", ".bin", ".jpg", ".png", ".pdf"):
                    events.extend(detect_and_parse(child))
        elif path.is_file():
            events.extend(detect_and_parse(path))
    return merge_events(events)


def write_timeline(events: list[Event], out_csv: Path, out_json: Path | None = None) -> None:
    rows = [e.to_row() for e in events]
    columns: list[str] = ["timestamp", "epoch", "source", "kind", "summary"]
    for row in rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    with out_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    if out_json:
        out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
