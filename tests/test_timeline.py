from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfir.timeline import build_timeline, parse_timestamp, write_timeline, parse_evtx_xml_file, parse_zeek_file, parse_text_log


def test_parse_timestamp_variants():
    assert parse_timestamp("2026-12-27T10:00:00Z").year == 2026
    assert parse_timestamp("2026-12-27 10:00:00+00:00").hour == 10
    assert parse_timestamp("1766829600").year == 2025
    assert parse_timestamp("1766829600000").year == 2025
    assert parse_timestamp("2026-12-27 10:00:00").tzinfo is not None
    assert parse_timestamp("not-a-time") is None


def test_csv_jsonl_zeek_xml_syslog_merge(tmp_path):
    csv_path = tmp_path / "mft.csv"
    csv_path.write_text("Timestamp,Filename,User\n2026-12-27 10:00:03,secret.txt,alice\n2026-12-27 10:00:01,cmd.exe,bob\n")

    jsonl = tmp_path / "sysmon.jsonl"
    jsonl.write_text("\n".join([
        json.dumps({"UtcTime": "2026-12-27 10:00:02", "Image": "C:\\Windows\\System32\\cmd.exe", "CommandLine": "cmd /c whoami"}),
        "not-json",
    ]))

    zeek = tmp_path / "conn.log"
    zeek.write_text(
        "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\n"
        "1766829601.000000\tC1\t10.0.0.5\t50000\t203.0.113.99\t443\ttcp\n"
    )

    evtx = tmp_path / "events.xml"
    evtx.write_text('''<?xml version="1.0"?>
<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <Event>
    <System>
      <EventID>4688</EventID>
      <TimeCreated SystemTime="2026-12-27T10:00:04.000Z"/>
      <Computer>HOST01</Computer>
    </System>
    <EventData>
      <Data Name="NewProcessName">C:\\Windows\\System32\\powershell.exe</Data>
      <Data Name="CommandLine">powershell -enc AAAA</Data>
    </EventData>
  </Event>
</Events>''')

    audit = tmp_path / "audit.log"
    audit.write_text('type=EXECVE msg=audit(1798365600.123:42): argc=2 a0="curl" a1="http://evil.example.com"\n'
                     'Dec 27 10:00:05 host sshd[123]: Accepted publickey for admin\n')

    events = build_timeline([tmp_path])
    assert len(events) == 7
    kinds = {e.kind for e in events}
    assert {"csv", "jsonl", "zeek", "evtx", "auditd", "syslog"} <= kinds
    timestamps = [e.timestamp for e in events if e.timestamp]
    assert timestamps == sorted(timestamps)
    assert any("powershell" in e.summary.lower() for e in events)
    assert any("203.0.113.99" in json.dumps(e.to_row()) for e in events)
    out_csv = tmp_path / "out.csv"
    out_json = tmp_path / "out.json"
    write_timeline(events, out_csv, out_json)
    assert "powershell" in out_csv.read_text().lower()
    assert len(json.loads(out_json.read_text())) == 7


def test_zeek_parser_direct(tmp_path):
    p = tmp_path / "dns.log"
    p.write_text("#fields\tts\thost\tquery\n1.0\t1.2.3.4\tevil.example.com\n")
    events = parse_zeek_file(p)
    assert len(events) == 1 and events[0].fields["query"] == "evil.example.com"
