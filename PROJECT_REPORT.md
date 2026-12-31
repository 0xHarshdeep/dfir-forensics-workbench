# DFIR Forensics Workbench — Technical Report

## Summary

A Python package (`dfir/`) and Flask console implementing an evidence-first DFIR workflow:
IOC extraction with STIX 2.1 export, multi-format timeline normalisation, YARA-subset scanning,
Volatility JSON ingestion, SHA-256 evidence manifests, hash-chained custody log and NIST-style
report generation.

## Verification

- `python -m pytest -q`: 18 passed (IOC extraction/refang/STIX/enrichment mock server,
  timeline CSV/JSONL/Zeek/EVTX/auditd/syslog, YARA-lite, custody tamper detection, Volatility
  ingest, full case workflow, CLI end-to-end, dashboard end-to-end).
- Committed `cases/demo`: 7 IOCs, 8 timeline events, 3 YARA matches, 3 Volatility alerts,
  `verify` returns `ok: true` for manifest and custody chain.

## Layout

```text
dfir/                  iocs, timeline, yaralite, custody, artifacts, case, report, cli
dashboard/             live Flask case console (:5003)
yara/                  YARA-subset rule file
cases/demo/            synthetic evidence + generated outputs + IR_Report.md
cases/demo-reference/  Volatility-format pslist JSON sample
tests/                 18 pytest tests
```
