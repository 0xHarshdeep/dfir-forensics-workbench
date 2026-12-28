# Project 3 Technical Report & Case Study
## DFIR, IOC Enrichment & Timeline Workbench

**Author:** Harshdeep Singh  
**Domain:** Digital Forensics & Incident Response (DFIR) / IOC extraction / Threat-intelligence enrichment / Malware triage fundamentals  
**Target Roles:** SOC Analyst, DFIR Analyst (entry), Threat Intelligence Analyst (entry), Forensic Examiner (entry)  

---

## 1. Executive Summary

This project is a lightweight DFIR workflow workbench built around four small, inspectable components:

- A regex IOC extractor with optional VirusTotal and AbuseIPDB enrichment (`tools/ioc_extractor.py`).
- A CSV timeline normalizer that merges dated artifact exports into one sorted CSV (`tools/timeline_builder.py`).
- One generic YARA triage rule for ransomware/Mimikatz/encoded-PowerShell artifacts (`yara/malware_detect.yar`).
- A procedure runbook, a NIST SP 800-61r2 report template, and a local Flask demo UI.

The repository is a lab/demonstration toolkit, not a completed real-world incident investigation. All sample IOC values are documentation-range or placeholder values, and no real malware memory image is checked in.

---

## 2. Repository Layout

```text
dfir-forensics-workbench/
├── tools/ioc_extractor.py          # IOC extraction + optional VT/AbuseIPDB enrichment
├── tools/timeline_builder.py       # Merge/sort CSV artifact exports into timeline.csv
├── yara/malware_detect.yar         # One generic lab YARA rule
├── volatility/triage_runbook.sh    # Volatility 3 command checklist
├── reports/IR_Report_Template_NIST800-61.md
├── dashboard/app.py                # Flask demo console (port 5003)
├── strings.txt                     # One-line synthetic sample input
└── docs/screenshots/               # UI screenshots from the local Flask demo
```

---

## 3. What Each Component Actually Does

### 3.1 IOC Extractor + Enrichment (`tools/ioc_extractor.py`)

- Extracts MD5, SHA1 and SHA256 hex strings, IPv4 addresses, domains (limited TLD list), and HTTP(S) URLs from a text file.
- Filters IPv4 candidates with `ipaddress` to exclude loopback, multicast and reserved addresses.
- Writes `enriched.json` and `IOCs.txt`.
- VirusTotal (`/api/v3/files/<hash>`) and AbuseIPDB (`/api/v2/check`) lookups run only when API keys are supplied via `--vt-key` / `--abuse-key` or `VT_KEY` / `ABUSE_KEY` environment variables. Without keys, the `vt` and `abuse` sections remain `{}`.
- If `--vt-key` or `--abuse-key` starts with `paste-your-`, it is treated as empty.

### 3.2 Timeline Builder (`tools/timeline_builder.py`)

- Input: one or more CSV files exported from triage tools (Prefetch, MFT, EVTX, etc.).
- Picks the first available timestamp column from `EventTime`, `Created`, `Created0x10`, `Modified`, `LastWrite`, `Timestamp`, `Time`, `Date`.
- Parses a small set of common date formats plus ISO timestamps, sorts all rows chronologically, and writes `timeline.csv` with source filename and timestamp columns.
- It does not parse raw forensic images or collect artifacts itself; it expects CSVs to be provided.

### 3.3 YARA Rule (`yara/malware_detect.yar`)

Contains one rule, `Ransomware_Generic_Lab`, with string groups for:

- Ransomware notes / shadow-copy deletion (`.onion`, `YOUR FILES HAVE BEEN ENCRYPTED`, `vssadmin delete shadows`).
- Mimikatz indicators (`mimikatz`, `sekurlsa::logonpasswords`, `Invoke-Mimikatz`).
- Base64 PowerShell (`FromBase64String`) and private-range HTTP C2 strings.

Condition requires two matching strings from a group or three overall. It is a generic lab triage rule, not a family-specific Cobalt Strike signature.

### 3.4 Runbook and Report Template

- `volatility/triage_runbook.sh` lists Volatility 3 commands for process, injection, network, credential and persistence triage, plus a YARA sweep command.
- `reports/IR_Report_Template_NIST800-61.md` is a blank markdown template covering executive summary, chain of custody, timeline, IOCs, containment/recovery, and lessons learned.

### 3.5 Flask Demo Dashboard

- `dashboard/app.py` serves `dashboard/templates/index.html` on port 5003.
- The template is a static illustrative UI mockup; values shown in the cards (PID 4012, 92/100 scores, named actors) are demo placeholders, not results computed from the repo's sample data.
- The `/api/run-pipeline` endpoint invokes `tools/ioc_extractor.py` on `strings.txt` and refreshes `enriched.json`.

---

## 4. Verified Sample Run

Input: `strings.txt`

```text
mimikatz sekurlsa abcdef0123456789abcdef0123456789 evil.example.com 203.0.113.99 https://evil.example.com/payload
```

Extraction result from `tools/ioc_extractor.py`:

```json
{
  "hashes": ["abcdef0123456789abcdef0123456789"],
  "ips": ["203.0.113.99"],
  "urls": ["https://evil.example.com/payload"],
  "domains": ["evil.example.com"]
}
```

With API keys supplied locally, AbuseIPDB returned a live response for the documentation-range IP `203.0.113.99` (`abuse_score: 0`, `usage: "Reserved"`), proving the enrichment call path works; VirusTotal returned `{}` for the synthetic hash `abcdef...`. These are sample/placeholder indicators, not evidence of a real incident.

Command:

```bash
python tools/ioc_extractor.py --input strings.txt --out enriched.json
python tools/timeline_builder.py --csv prefetch.csv mft.csv evtx.csv --out timeline.csv
yara yara/malware_detect.yar -r /mnt/evidence/
```

---

## 5. Limitations and Non-Claims

- **No real malware memory image is included.** `strings.txt` is a one-line synthetic sample containing RFC 5737 / `example.com` placeholders and an illustrative hex hash.
- **No named intrusion or adversary attribution is established.** The dashboard mockup text is illustrative UI only; the project does not attribute activity to APT29, FIN7 or any other actor.
- **No real Cobalt Strike analysis is present.** The YARA file contains one generic lab rule; there is no beacon/XOR signature pack or real memory dump.
- **Threat-intelligence enrichment is API-key gated and demonstrated on placeholder indicators only.**
- **Timeline builder is a CSV normalizer**, not a full artifact parser.
- **Dashboard is a static Flask demo UI**, not a live forensic console.

---

## 6. Interview-Ready Summary

- "I built a small DFIR utility set: an IOC extractor that pulls hashes, IPs, domains and URLs from text dumps and optionally enriches them through VirusTotal and AbuseIPDB, a CSV timeline normalizer, and one generic YARA triage rule."
- "I validated the extractor on a synthetic sample with placeholder indicators; AbuseIPDB enrichment worked against the documentation-range IP and returned Reserved/0, while VirusTotal had no record for the synthetic hash."
- "I want to be clear about scope: the repo is a lab toolkit with templates and a demo UI, not a completed live incident investigation."
