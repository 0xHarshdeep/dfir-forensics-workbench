"""IOC extraction, defang/refang, STIX 2.1 export and optional enrichment."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests

HASH_PATTERNS = [
    ("sha256", re.compile(r"\b[a-fA-F0-9]{64}\b")),
    ("sha1", re.compile(r"\b[a-fA-F0-9]{40}\b")),
    ("md5", re.compile(r"\b[a-fA-F0-9]{32}\b")),
]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6 = re.compile(r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![0-9a-fA-F:])")
URL = re.compile(r"https?://[^\s'\"<>)\]]+", re.I)
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I)
CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

# Common file extensions that look like domains but are filenames.
FILE_EXTS = {
    "exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "txt", "log", "json", "xml", "csv",
    "zip", "rar", "7z", "pdf", "doc", "docx", "xls", "xlsx", "py", "js", "html", "htm",
    "png", "jpg", "jpeg", "gif", "bin", "dat", "tmp", "lnk", "ini", "cfg", "conf",
    "yml", "yaml", "md", "evtx", "pcap", "raw", "vmem", "dmp", "yar", "rules",
}


def refang(text: str) -> str:
    """Turn defanged indicators back into usable ones."""
    replacements = [
        ("[.]", "."), ("(.)", "."), ("{.}", "."), ("[dot]", "."), ("(dot)", "."), (" dot ", "."),
        ("hxxp", "http"), ("HXXP", "http"), ("[:]", ":"), ("[@]", "@"), ("[at]", "@"),
        ("[://]", "://"), ("[?]", "?"),
    ]
    out = text
    for old, new in replacements:
        out = out.replace(old, new)
    return out


def defang(text: str) -> str:
    return (text.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]").replace("@", "[@]"))


@dataclass
class IOC:
    value: str
    kind: str
    source: str = ""

    def to_dict(self) -> dict:
        return {"value": self.value, "type": self.kind, "source": self.source}


@dataclass
class ExtractionResult:
    iocs: list[IOC] = field(default_factory=list)

    def by_kind(self, kind: str) -> list[str]:
        return sorted({i.value for i in self.iocs if i.kind == kind})

    def as_dict(self) -> dict:
        return {
            "hashes": {k: self.by_kind(k) for k in ("sha256", "sha1", "md5") if self.by_kind(k)},
            "ips": sorted(self.by_kind("ipv4") + self.by_kind("ipv6")),
            "ipv4": self.by_kind("ipv4"),
            "ipv6": self.by_kind("ipv6"),
            "urls": self.by_kind("url"),
            "domains": self.by_kind("domain"),
            "emails": self.by_kind("email"),
            "cves": [c.upper() for c in self.by_kind("cve")],
            "count": len({i.value for i in self.iocs}),
        }

    def flat_values(self) -> list[str]:
        return sorted({self._flat(i) for i in self.iocs})

    @staticmethod
    def _flat(ioc: IOC) -> str:
        return ioc.value


def _is_internal(addr: ipaddress._BaseAddress) -> bool:
    if isinstance(addr, ipaddress.IPv4Address):
        return (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified
                or addr in ipaddress.ip_network("10.0.0.0/8")
                or addr in ipaddress.ip_network("172.16.0.0/12")
                or addr in ipaddress.ip_network("192.168.0.0/16")
                or addr in ipaddress.ip_network("0.0.0.0/8"))
    return (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified
            or addr in ipaddress.ip_network("fc00::/7"))


def _valid_ip(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local)


def _domain_ok(value: str) -> bool:
    lowered = value.lower().strip(".")
    tld = lowered.rsplit(".", 1)[-1]
    if tld in FILE_EXTS:
        return False
    if lowered.startswith("www."):
        lowered = lowered[4:]
    return len(lowered) <= 253 and "." in lowered and not lowered.replace(".", "").isdigit()


def extract(text: str, source: str = "", include_private: bool = False) -> ExtractionResult:
    iocs: list[IOC] = []
    seen: set[tuple[str, str]] = set()

    def add(value: str, kind: str) -> None:
        key = (kind, value)
        if key in seen:
            return
        seen.add(key)
        iocs.append(IOC(value=value, kind=kind, source=source))

    clean = refang(text)

    for kind, pattern in HASH_PATTERNS:
        for match in pattern.findall(clean):
            add(match.lower(), kind)

    for match in IPV4.findall(clean):
        if _valid_ip(match) and (include_private or not _is_internal(ipaddress.ip_address(match))):
            add(match, "ipv4")

    for match in IPV6.findall(clean):
        try:
            addr = ipaddress.ip_address(match)
            if isinstance(addr, ipaddress.IPv6Address) and _valid_ip(match) and (include_private or not _is_internal(addr)):
                add(match.lower(), "ipv6")
        except ValueError:
            continue

    urls = URL.findall(clean)
    for url in urls:
        add(url.rstrip(".,;"), "url")
    hostnames_from_urls = set()
    for url in urls:
        parsed = urlparse(url)
        if parsed.hostname and _domain_ok(parsed.hostname):
            hostnames_from_urls.add(parsed.hostname.lower())
            add(parsed.hostname.lower(), "domain")

    for email in EMAIL.findall(clean):
        add(email.lower(), "email")

    for domain in DOMAIN.findall(clean):
        lowered = domain.lower().rstrip(".")
        if lowered in hostnames_from_urls:
            continue
        if _domain_ok(lowered):
            add(lowered, "domain")

    for cve in CVE.findall(clean):
        add(cve.upper(), "cve")

    return ExtractionResult(iocs)


def extract_file(path: Path, include_private: bool = False) -> ExtractionResult:
    data = path.read_bytes()
    decoded = data.decode("utf-8", errors="ignore")
    return extract(decoded, source=path.name, include_private=include_private)


def stix_bundle(result: ExtractionResult) -> dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict] = []
    pattern_map = {
        "ipv4": "ipv4-addr", "ipv6": "ipv6-addr", "domain": "domain-name", "url": "url",
        "email": "email-addr", "sha256": "file", "sha1": "file", "md5": "file", "cve": "vulnerability",
    }
    for idx, ioc in enumerate(result.iocs):
        obj_type = pattern_map.get(ioc.kind, "x-custom")
        base = {
            "type": obj_type,
            "spec_version": "2.1",
            "id": f"{obj_type}--{abs(hash((ioc.kind, ioc.value))) % (16 ** 8):08x}-0000-4000-8000-{idx:012x}",
            "created": now, "modified": now,
            "x_ioc_type": ioc.kind, "value": ioc.value,
        }
        if ioc.kind in ("sha256", "sha1", "md5"):
            base["hashes"] = {f"{ioc.kind.upper()}": ioc.value}
        objects.append(base)
    return {
        "type": "bundle",
        "id": f"bundle--{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "spec_version": "2.1",
        "objects": objects,
    }


def enrich(result: ExtractionResult, vt_key: str = "", abuse_key: str = "",
           vt_base: str = "https://www.virustotal.com/api/v3",
           abuse_base: str = "https://api.abuseipdb.com/api/v2",
           max_lookups: int = 20, timeout: int = 15) -> dict[str, Any]:
    enriched: dict[str, Any] = {"iocs": result.as_dict(), "vt": {}, "abuse": {}, "errors": []}
    hashes = [i.value for i in result.iocs if i.kind in ("sha256", "sha1", "md5")]
    ips = [i.value for i in result.iocs if i.kind == "ipv4"]
    if vt_key:
        for digest in sorted(set(hashes))[:max_lookups]:
            try:
                res = requests.get(f"{vt_base.rstrip('/')}/files/{digest}",
                                   headers={"x-apikey": vt_key}, timeout=timeout)
                if res.status_code == 200:
                    stats = res.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    enriched["vt"][digest] = {
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "link": f"https://www.virustotal.com/gui/file/{digest}",
                    }
                else:
                    enriched["errors"].append(f"vt {digest}: HTTP {res.status_code}")
            except requests.RequestException as exc:
                enriched["errors"].append(f"vt {digest}: {exc}")
    if abuse_key:
        for ip in sorted(set(ips))[:max_lookups]:
            try:
                res = requests.get(f"{abuse_base.rstrip('/')}/check",
                                   headers={"Key": abuse_key, "Accept": "application/json"},
                                   params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=timeout)
                if res.status_code == 200:
                    data = res.json().get("data", {})
                    enriched["abuse"][ip] = {
                        "abuse_score": data.get("abuseConfidenceScore"),
                        "usage": data.get("usageType"),
                        "country": data.get("countryCode"),
                    }
                else:
                    enriched["errors"].append(f"abuse {ip}: HTTP {res.status_code}")
            except requests.RequestException as exc:
                enriched["errors"].append(f"abuse {ip}: {exc}")
    return enriched


def write_outputs(result: ExtractionResult, out_json: Path, out_txt: Path | None = None,
                  write_stix: bool = False, enriched: dict | None = None) -> dict:
    payload = enriched if enriched is not None else {"iocs": result.as_dict(), "vt": {}, "abuse": {}, "errors": []}
    out_json.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if out_txt:
        out_txt.write_text("\n".join(result.flat_values()) + ("\n" if result.iocs else ""), encoding="utf-8")
    if write_stix:
        stix_path = out_json.with_name(out_json.stem + ".stix.json")
        stix_path.write_text(json.dumps(stix_bundle(result), indent=2), encoding="utf-8")
    return payload
