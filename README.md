# DFIR Forensics Workbench

Investigation workbench with real parsers and evidence handling:

- **IOC extraction** (`dfir/iocs.py`): defang/refang, MD5/SHA1/SHA256, IPv4/IPv6, URLs, domains,
  emails, CVEs; dedupe; JSON/TXT/STIX 2.1 export; optional VirusTotal and AbuseIPDB enrichment
  (tested against a mock HTTP server; offline by default).
- **Timeline normaliser** (`dfir/timeline.py`): ingests CSV, JSONL (Sysmon-style), Zeek TSV logs,
  Windows EVTX XML and syslog/auditd text; normalises to UTC ISO timestamps and merges sort.
- **YARA-lite** (`dfir/yaralite.py`): stdlib parser/evaluator for a documented YARA subset
  (string literals, `nocase`, `wide`, `ascii`, `all/any/N of them`, boolean conditions).
  Not a full YARA engine — no regex, hex jumps, or modules.
- **Evidence integrity** (`dfir/custody.py`): SHA-256 manifest of evidence files with tamper
  detection, and a hash-chained custody log that detects edits/gaps.
- **Artifacts** (`dfir/artifacts.py`): ASCII + UTF-16LE string extraction, Volatility 3 JSON
  ingest for pslist/netscan with process heuristics (encoded PowerShell, LSASS dump via
  comsvcs, mimikatz, shadow-copy deletion, temp execution).
- **Case workspace + report** (`dfir/case.py`, `dfir/report.py`): per-case manifest, state,
  timeline, YARA results, Volatility alerts and NIST SP 800-61r2-style IR report.
- **Live dashboard** (`dashboard/app.py`): Flask UI on :5003 reading the case workspace and
  triggering real extract/timeline/YARA/report/verify runs.

## Quickstart

```bash
pip install -e ".[dev]"
python -m pytest -q                      # 18 tests
python -m dfir --case cases/demo init
python -m dfir --case cases/demo extract
python -m dfir --case cases/demo timeline
python -m dfir --case cases/demo yara --rules yara/malware_detect.yar
python -m dfir --case cases/demo volatility --json cases/demo-reference/pslist.json
python -m dfir --case cases/demo strings
python -m dfir --case cases/demo report
python -m dfir --case cases/demo verify
python dashboard/app.py                  # http://127.0.0.1:5003
```

## Verified on the committed demo case

`cases/demo/` contains synthetic (non-malware) evidence: a small binary with ransomware/mimikatz
strings, MFT CSV, Sysmon JSONL, Zeek `conn.log`, EVTX XML, auditd/syslog text, plus a Volatility
JSON sample in `cases/demo-reference/`.

- 7 IOCs extracted (hash, IP, domains, URLs).
- 8 timeline events merged across 6 formats in time order.
- 3 YARA-lite matches across 2 files.
- 3 Volatility process alerts.
- Manifest + custody chain verify OK.

## Honest boundaries

- Committed evidence is synthetic and generated for this lab; no real incident or malware image.
- Enrichment only runs when API keys are supplied; tests exercise it with a local mock server.
- YARA-lite is a documented subset, not libyara; use real `yara` for production rulesets.
- The dashboard is local-only with no authentication.
