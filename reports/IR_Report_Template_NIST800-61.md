# Incident Response Report — NIST SP 800-61r2
**Classification:** [Ransomware / Intrusion / BEC] | **Severity:** [P1-P4]
**Handler:** <name> | **Date:** <YYYY-MM-DD> | **ID:** IR-2026-XXX

## 1. Executive summary (3-5 lines for leadership)
What happened, business impact, containment status, recovery ETA.

## 2. Chain of custody
| # | Artifact | Hash (SHA-256) | Collected by/time | Storage |
|---|----------|----------------|-------------------|---------|
| 1 | mem.vmem | <hash> | <who>/<when> | encrypted drive SN |
| 2 | disk.E01 | <hash> | | |

> Hash before + after analysis. `sha256sum artifact > artifact.sha256`.

## 3. Timeline (NIST Detection & Analysis)
| Time (UTC) | Source | Event | ATT&CK |
|------------|--------|-------|--------|
| 10:02:11 | Prefetch | `mimikatz.exe` first exec | T1003 |
| 10:03:44 | Sysmon EID10 | lsass.exe access granted 0x1410 | T1003.001 |
| 10:05:02 | Suricata | C2 beacon 203.0.113.45:4444 | T1071 |

Attach `timeline.csv` from `tools/timeline_builder.py`.

## 4. Root cause + scope
Initial access vector, privilege escalation path, lateral movement, exfil estimate.

## 5. IOCs + YARA
Paste `IOCs.txt` output + VirusTotal/AbuseIPDB scores. Link `yara/malware_detect.yar` hit counts.

## 6. Containment / Eradication / Recovery (NIST phases)
- Contained: host isolated, IP blocked (SOAR log), creds rotated.
- Eradicated: persistence removed (list keys/tasks), rebuilt from gold image.
- Recovered: restored from immutable backup verified with `restic check`.

## 7. Lessons learned + hardening
EDR gap, Sigma rule added, patch applied, tabletop date.
