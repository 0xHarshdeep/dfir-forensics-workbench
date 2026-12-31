# DFIR Case Report — demo

Generated: 2026-12-31T07:28:40.995523+00:00

## 1. Summary
- IOC count: 7
- Timeline events: 8
- YARA matched files: 2
- Volatility alerts: 3

## 2. Indicators of Compromise
### hashes
- `d41d8cd98f00b204e9800998ecf8427e`

### ips
- `203.0.113.99`

### domains
- `evil.example.com`
- `schemas.microsoft.com`

### urls
- `http://evil.example.com/stage2`
- `http://schemas.microsoft.com/win/2004/08/events/event`
- `https://evil.example.com/payload.bin`

## 3. Volatility Process Alerts
- PID 1234 `powershell.exe` — encoded PowerShell — `powershell -enc SQBFAFgA`
- PID 2222 `rundll32.exe` — LSASS dump via comsvcs — `rundll32 comsvcs.dll, MiniDump 624 lsass.dmp full`
- PID 3300 `mimikatz.exe` — credential dumping tooling — `mimikatz sekurlsa::logonpasswords`

## 4. YARA Matches
- `events.xml` matched `Encoded_PowerShell` on strings ['$enc']
- `memory-sample.raw` matched `Ransomware_Generic` on strings ['$ransom_note', '$vss_delete', '$mimikatz', '$sekurlsa']
- `memory-sample.raw` matched `Encoded_PowerShell` on strings ['$enc_wide']

## 5. Verification
- Evidence manifest: OK
- Custody chain: OK

## 6. Next Steps
1. Pivot on each IOC in SIEM/EDR and record results.
2. Preserve evidence hashes before handling; re-run `dfir verify`.
3. Escalate containment per NIST SP 800-61r2 if a YARA or Volatility alert is confirmed.
