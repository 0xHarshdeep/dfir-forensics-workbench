# Ransomware & Memory Forensics Investigation Workbench
**Stack:** Volatility 3 + Autopsy/KAPE + YARA + Python + VirusTotal/AbuseIPDB | **Std:** NIST SP 800-61r2, ATT&CK Navigator

## Workflow
```
mem.vmem --Volatility (pslist/malfind/netscan)--> IOCs --ioc_extractor.py--> VT/AbuseIPDB
disk.E01 --KAPE/Autopsy (Prefetch/Shimcache/$MFT/EVTX)--> timeline_builder.py --> timeline.csv
both --> YARA sweep --> IR_Report_Template_NIST800-61.md
```

## Quick start
```bash
pip install volatility3 requests yara-python
strings mem.raw > strings.txt
python tools/ioc_extractor.py --input strings.txt --vt-key $VT_KEY --abuse-key $ABUSE_KEY
python tools/timeline_builder.py --csv prefetch.csv mft.csv evtx.csv --out timeline.csv
yara yara/malware_detect.yar -r /mnt/evidence/
```

## What to capture (order of volatility)
Memory first (`winpmem`), then disk image (`dcfldd`), then logs. Hash everything for chain-of-custody.

## ATT&CK mapping
Focus: T1055 Process Injection (malfind), T1003 Credential Dumping (lsass), T1486 Ransomware (ransom notes + `vssadmin delete shadows`).

## Visual Proof & Interactive Web Console
![DFIR Workbench UI](docs/screenshots/dfir_investigation_ui.jpg)
*Real screenshot captured directly from live console running on Firefox.*

* **Launch Interactive Web Console:** `./run_dashboard.sh` (Access at [http://127.0.0.1:5003](http://127.0.0.1:5003))
* **Full Technical Case Study Report:** [PROJECT_REPORT.md](./PROJECT_REPORT.md)

## Dashboard data is a demo

The workbench UI reads/counts the sample IOC output (`extracted_iocs.json` / `enriched_threat_intel.json`)
when present and otherwise shows an empty state; the dashboard numbers are illustrative, not from a
production case file.

## What is real and what is not

**Real, verified on 2026-12-22**

- `tools/ioc_extractor.py` runs on the sample `strings.txt` and writes a JSON IOC file
  (`hashes: 1, ips: 1, domains: 1, urls: 1`; VirusTotal/AbuseIPDB enrichment only when API
  keys are supplied via `--vt-key` / `--abuse-key`, otherwise the `vt`/`abuse` blocks are `{}`).
- `tools/timeline_builder.py` normalises CSV timestamps and merges sources into `timeline.csv`.
- `yara/malware_detect.yar` contains one rule (`Ransomware_Generic_Lab`) with ransomware,
  Mimikatz, encoded-PowerShell, shadow-copy-deletion and private-C2 string groups;
  the Volatility runbook (`volatility/triage_runbook.sh`) and `reports/IR_Report_Template_NIST800-61.md`
  are the procedure and report template.
- The three screenshots in `docs/screenshots/` were captured from the local Flask UI
  (`dashboard/app.py`, `./run_dashboard.sh`, port 5003).

**Not claimed / limitations**

- **No real malware memory image is checked in.** `strings.txt` is a one-line sample
  (`mimikatz sekurlsa abcdef... evil.example.com 203.0.113.99 https://evil.example.com/payload`);
  its hash is an illustrative hex string and the IPs/domains are RFC 5737 / `example.com`
  placeholders. The workflow was demonstrated on those samples, not on a live Windows image.
- The IOCs and timeline in the dashboard are the sample data from this repo, not an
  investigation of a named incident.
- VirusTotal / AbuseIPDB enrichment makes network calls only when keys are passed; without
  keys the enrichment blocks stay empty.
- The dashboard and report are a Flask demo + markdown template; `PROJECT_REPORT.md` is the
  case-study write-up.

