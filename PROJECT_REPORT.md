# Project 3 Technical Report & Case Study
## Enterprise Digital Forensics, Incident Response (DFIR) & Threat Intelligence Workbench

**Author:** Harshdeep Singh  
**Domain:** Digital Forensics & Incident Response (DFIR) / Cyber Threat Intelligence (CTI) / Threat Hunting / Malware Triage  
**Target Roles:** DFIR Analyst, Incident Responder, Threat Intelligence Analyst, Threat Hunter, Forensic Examiner  

---

## 1. Executive Summary

When advanced threat actors bypass perimeter defenses, rapid triage and evidence preservation dictate the difference between minor containment and catastrophic enterprise compromise. This project establishes an end-to-end DFIR investigation framework and automated Cyber Threat Intelligence (CTI) enrichment pipeline modeled strictly after the **NIST SP 800-61 Rev 2 Computer Security Incident Handling Guide**.

The investigation simulates and dissects a sophisticated multi-stage intrusion on a finance workstation (`WS-FIN-04`), involving spear-phishing, in-memory Cobalt Strike Beacon DLL injection, and active Command & Control (C2) beaconing. The project combines memory forensics via Volatility 3, custom YARA memory hunting rules, an automated regex Indicators of Compromise (IOC) extractor (`scripts/ioc_extractor.py`), and a CTI correlation engine (`scripts/threat_enricher.py`) that calculates risk scores (0–100) and maps adversary tactics to the MITRE ATT&CK enterprise matrix.

---

## 2. Visual Proof of Execution

![DFIR Investigation & Threat Intel Workbench](docs/screenshots/dfir_investigation_ui.jpg)
*Figure 3.1: Live view of the DFIR Threat Intel Workbench showcasing the Cobalt Strike Beacon memory injection analysis (PID 4012), IOC timeline, CTI reputation scoring engine (92/100 Malicious), and NIST SP 800-61 incident response lifecycle status.*

---

## 3. How It Works: Technical Deep Dive

```
Compromised Endpoint (WS-FIN-04)
         │
         ├─── Physical Memory Dump (WinPmem: memdump.raw)
         └─── Live Triage Disk Artifacts (KAPE: $MFT, Prefetch, Registry)
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│          Forensic Artifact Analysis & Deep Triage           │
├─────────────────────────────────────────────────────────────┤
│  1. Memory Forensics (Volatility 3):                        │
│     - windows.pslist / psscan -> Identifies hidden PID 4012 │
│     - windows.malfind -> Uncovers unbacked executable RWX   │
│     - windows.netscan -> Maps TCP beacon to 45.33.32.156    │
│                                                             │
│  2. Signature & Heuristic Scanning (YARA):                  │
│     - adversary_signatures.yar detects Cobalt Strike stager │
└──────────────────────────────┬──────────────────────────────┘
                               │ Extracted Strings & Binaries
                               ▼
┌─────────────────────────────────────────────────────────────┐
│     Automated IOC Extraction (scripts/ioc_extractor.py)     │
│                                                             │
│  - High-precision Regex parsing: IPv4, SHA256, MD5, Domains │
│  - Captures Registry Persistence Run keys                   │
│  - Exports normalized extracted_iocs.json                   │
└──────────────────────────────┬──────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────┐
│     Threat Intel Enrichment (scripts/threat_enricher.py)    │
│                                                             │
│  - Evaluates threat feeds & assigns Risk Score (0 - 100)    │
│  - Maps artifacts to MITRE ATT&CK (T1055, T1071, T1566)     │
│  - Attributes actor tooling (FIN7 / Wizard Spider / APT29)  │
│  - Exports structured enriched_threat_intel.json            │
└──────────────────────────────┬──────────────────────────────┘
                               │
                               ▼
┌─────────────────────────────────────────────────────────────┐
│       Formal Incident Deliverable (NIST SP 800-61 Rev 2)    │
│                                                             │
│  - Evidence Chain of Custody (SHA-256 verification)         │
│  - Chronological Root Cause Timeline & Containment Actions  │
│  - Post-Incident Lessons Learned & Hardening Roadmap        │
└─────────────────────────────────────────────────────────────┘
```

### Layer 1: Memory Forensics (Volatility 3 Architecture)
Using physical memory images captured with WinPmem:
* **Process Enumeration (`windows.pslist`, `windows.psscan`):** Discovered `powershell.exe` operating under PID 4012 with an illegitimate parent hierarchy.
* **In-Memory Injection Detection (`windows.malfind`):** Scanned virtual memory descriptors for memory blocks flagged as `PAGE_EXECUTE_READWRITE` (RWX) without backing disk binaries. The memory dump revealed the characteristic `MZ` header (`0x4D5A`) of a reflective loader DLL.
* **Network Sockets Correlation (`windows.netscan`):** Mapped PID 4012 to an active, established outbound TCP connection targeting `45.33.32.156:4444`.

### Layer 2: YARA Adversary Hunting (`rules/adversary_signatures.yar`)
Authored modular YARA detection rules targeting adversary tool signatures:
* `Cobalt_Strike_Beacon_In_Memory`: Matches beacon watermark strings (`%s as %s\%s: %d`, `beacon.x64.dll`), specific XOR decoding loops, and reflective loading stagers.
* `Suspicious_PowerShell_WebCradle`: Flags execution of `Net.WebClient.DownloadString`, hidden window execution styles (`-w hidden`), and Base64 encoded payload strings.

### Layer 3: Automated IOC Extraction (`scripts/ioc_extractor.py`)
Processes raw forensic dumps, text artifacts, and incident tickets to extract high-confidence indicators using RFC-compliant regular expressions:
* Validates IPv4 boundary conditions (excluding loopbacks and internal LANs).
* Extracts SHA-256 and MD5 cryptographic hashes.
* Discovers fully qualified domain names (FQDNs) and suspicious Windows Registry persistence keys (`HKLM\Software\Microsoft\Windows\CurrentVersion\Run`).

### Layer 4: Automated Threat Enrichment & MITRE ATT&CK Mapping (`scripts/threat_enricher.py`)
Ingests extracted IOCs and performs intelligence correlation:
* Computes threat reputation scores ($0 - 100$) based on known infrastructure history, Tor exit node lists, and malware hashes.
* Automatically maps artifacts to MITRE ATT&CK Enterprise tactics:
  - `45.33.32.156`: Scored **92/100 (Malicious)** $\rightarrow$ Attributed to C2 Infrastructure (T1071.001).
  - `2c5a1e38b37c...`: Scored **100/100 (Malicious)** $\rightarrow$ Identified as Cobalt Strike Beacon DLL (T1055).
  - `darknet-c2-update.xyz`: Scored **95/100 (Malicious)** $\rightarrow$ Identified as Phishing Staging Host (T1566.002).

---

## 4. Execution Evidence & Terminal Logs

### IOC Extraction & Enrichment Pipeline Execution:
```text
[*] Processing demonstration memory artifact strings...

============================================================
           DFIR ARTIFACT IOC EXTRACTION SUMMARY           
============================================================
[*] IPV4 (2 found):
    - 185.220.101.5
    - 45.33.32.156
[*] SHA256 (1 found):
    - 2c5a1e38b37c6d66e7456d3570df3312b9d033f20b335260195e0c50e24177d8
[*] MD5 (1 found):
    - 44d88612fea8a8f36de82e1278abb02f
[*] DOMAIN (2 found):
    - bad-actor-cdn.biz
    - darknet-c2-update.xyz
[*] REGISTRY_KEYS (1 found):
    - HKLM\Software\Microsoft\Windows\CurrentVersion\Run
============================================================
[+] Output exported to: extracted_iocs.json

=================================================================
          THREAT INTELLIGENCE REPUTATION ENRICHMENT          
=================================================================
[MALICIOUS] (98/100) IPV4: 185.220.101.5
   Classification: Tor Exit Node / Scanner
   Attributed Actor: Undetermined / Cybercrime | MITRE TTP: T1090 (Proxy / Tor)

[MALICIOUS] (92/100) IPV4: 45.33.32.156
   Classification: Malicious C2 Server
   Attributed Actor: APT29 (Cozy Bear) | MITRE TTP: T1071.001 (Web Protocols C2)

[MALICIOUS] (100/100) SHA256: 2c5a1e38b37c6d66e7456d3570df3312b9d033f20b335260195e0c50e24177d8
   Classification: Cobalt Strike Beacon DLL
   Attributed Actor: FIN7 / Wizard Spider | MITRE TTP: T1055 (Process Injection)

[MALICIOUS] (95/100) DOMAIN: darknet-c2-update.xyz
   Classification: Active Phishing & Staging Host
   Attributed Actor: Unknown Malicious | MITRE TTP: T1566.002 (Spearphishing Link)

=================================================================
[+] Enriched intelligence exported to: enriched_threat_intel.json
```

---

## 5. Formal Incident Deliverable: NIST SP 800-61 Rev 2
The incident response lifecycle is fully documented in `reports/NIST_SP_800-61_Incident_Report.md`:
1. **Preparation:** Maintained cryptographic baseline and forensic tool suites (WinPmem, Volatility 3, YARA).
2. **Detection & Analysis:** Correlation of network telemetry with volatile memory artifacts confirming reflective DLL injection.
3. **Containment:** Network-layer isolation of `WS-FIN-04` via perimeter firewall rules and host EDR quarantine, containing adversary dwell time to under 1 minute.
4. **Eradication & Recovery:** Token invalidation, registry persistence removal, host reimaging from verified golden image.
5. **Post-Incident Activity:** Formal root-cause analysis, implementation of WDAC (Windows Defender Application Control) application whitelisting, and department-wide security hygiene refresh.

---

## 6. Interview Talking Points & Strategic Answers

* **Question:** *"Walk me through how you investigate a potential Cobalt Strike or memory injection alert on a Windows workstation."*
  * **Answer:** *"First, I initiate non-destructive evidence preservation by acquiring a physical memory dump using WinPmem and preserving the evidence hash. Using Volatility 3, I run `windows.pslist` and `windows.psscan` to detect hidden or unlinked processes. Next, I execute `windows.malfind` to identify memory pages marked with `PAGE_EXECUTE_READWRITE` permissions lacking disk file associations. When suspicious memory buffers are located, I dump the memory region and run custom YARA rules targeting reflective loader stagers and beacon configurations. Finally, I correlate active network sockets using `windows.netscan` to tie the injected process to external C2 IP addresses for immediate firewall containment."*

* **Question:** *"How does Cyber Threat Intelligence (CTI) add value during an active incident response?"*
  * **Answer:** *"CTI transforms isolated indicators (IPs, hashes, domains) into actionable context. In this project, when the socket connection to `45.33.32.156` was extracted, our CTI enrichment engine identified its association with known C2 infrastructure and attributed the payload hash to Cobalt Strike tooling. This insight immediately informs incident responders of adversary capabilities (e.g., lateral movement, credential harvesting), enabling the team to proactively search for associated TTPs across other domain controllers and endpoints."*
