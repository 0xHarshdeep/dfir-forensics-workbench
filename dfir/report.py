"""NIST SP 800-61r2 style incident report renderer from case state."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


def render_report(state: dict) -> str:
    case_name = state.get("case", "case")
    ioc_summary = state.get("ioc_summary", {})
    lines = [
        f"# DFIR Case Report — {case_name}",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## 1. Summary",
        f"- IOC count: {ioc_summary.get('count', 0)}",
        f"- Timeline events: {state.get('timeline_count', 0)}",
        f"- YARA matched files: {sum(1 for r in state.get('yara_results', []) if r.get('matches'))}",
        f"- Volatility alerts: {len(state.get('volatility', {}).get('alerts', []))}",
        "",
        "## 2. Indicators of Compromise",
    ]
    if ioc_summary:
        for label in ("hashes", "ips", "domains", "urls", "emails", "cves"):
            values = ioc_summary.get(label) or []
            if isinstance(values, dict):
                values = [v for items in values.values() for v in items]
            if values:
                lines.append(f"### {label}")
                for value in values[:50]:
                    lines.append(f"- `{value}`")
                lines.append("")
    else:
        lines.append("No IOC extraction run yet.")
        lines.append("")

    lines += ["## 3. Volatility Process Alerts"]
    alerts = state.get("volatility", {}).get("alerts", [])
    if alerts:
        for alert in alerts:
            lines.append(f"- PID {alert.get('pid')} `{alert.get('name')}` — {alert.get('reason')} — `{alert.get('cmdline')}`")
    else:
        lines.append("No suspicious process alerts recorded.")
    lines += ["", "## 4. YARA Matches"]
    for entry in state.get("yara_results", []):
        for match in entry.get("matches", []):
            lines.append(f"- `{entry.get('file')}` matched `{match.get('rule')}` on strings {match.get('strings')}")
    if not any(e.get("matches") for e in state.get("yara_results", [])):
        lines.append("No YARA rule matches.")
    lines += ["", "## 5. Verification"]
    verification = state.get("verification", {})
    if verification:
        lines.append(f"- Evidence manifest: {'OK' if verification.get('manifest', {}).get('ok') else 'FAIL'}")
        lines.append(f"- Custody chain: {'OK' if verification.get('custody', {}).get('ok') else 'FAIL'}")
    else:
        lines.append("Verification not run.")
    lines += ["", "## 6. Next Steps",
              "1. Pivot on each IOC in SIEM/EDR and record results.",
              "2. Preserve evidence hashes before handling; re-run `dfir verify`.",
              "3. Escalate containment per NIST SP 800-61r2 if a YARA or Volatility alert is confirmed.",
              ""]
    return "\n".join(lines)
