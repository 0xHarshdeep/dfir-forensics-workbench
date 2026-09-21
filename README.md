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
