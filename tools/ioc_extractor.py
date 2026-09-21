"""IOC extractor + threat-intel enrichment (VirusTotal + AbuseIPDB).
Parses Volatility/Autopsy text, memory strings, EVTX CSV for hashes/IPs/domains/URLs.
Enriches via APIs if keys present, else offline. Outputs enriched.json + IOCs.txt.
Usage: python ioc_extractor.py --input strings.txt --vt-key $VT_KEY --abuse-key $ABUSE_KEY
"""
from __future__ import annotations
import argparse, hashlib, ipaddress, json, logging, re
from pathlib import Path
import requests

LOG = logging.getLogger("ioc")
MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|ru|cn|xyz|top|onion|io|in)(?::\d+)?\b", re.I)
URL = re.compile(r"https?://[^\s'\"<>]+", re.I)

def load_dotenv() -> str | None:
    """Load KEY=VALUE from nearest .env (cwd -> script parents), no deps. Returns path or None."""
    import os
    candidates = [Path.cwd() / ".env"]
    for p in Path(__file__).resolve().parents:
        candidates.append(p / ".env")
        if (p / ".git").exists() or p == Path.home():
            break
    for env in candidates:
        if not env.is_file():
            continue
        for line in env.read_text(errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip("'\"")
            if k and k not in os.environ:
                os.environ[k] = v
        return str(env)
    return None

def valid_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_loopback or a.is_multicast or a.is_reserved)
    except ValueError:
        return False

def extract(text: str) -> dict:
    hashes = set(MD5.findall(text)) | set(SHA1.findall(text)) | set(SHA256.findall(text))
    ips = {i for i in IPV4.findall(text) if valid_ip(i)}
    urls = set(URL.findall(text))
    domains = {d.lower().rstrip(".") for d in DOMAIN.findall(text)}
    return {"hashes": sorted(hashes), "ips": sorted(ips), "urls": sorted(urls)[:200], "domains": sorted(domains)}

def vt_lookup(h: str, key: str) -> dict:
    try:
        r = requests.get(f"https://www.virustotal.com/api/v3/files/{h}",
            headers={"x-apikey": key}, timeout=15)
        if r.status_code == 200:
            s = r.json()["data"]["attributes"]["last_analysis_stats"]
            return {"malicious": s.get("malicious", 0), "vt_link": f"https://www.virustotal.com/gui/file/{h}"}
    except Exception as e:
        LOG.warning("vt %s: %s", h, e)
    return {}

def abuse_lookup(ip: str, key: str) -> dict:
    try:
        r = requests.get("https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=15)
        if r.status_code == 200:
            d = r.json()["data"]
            return {"abuse_score": d.get("abuseConfidenceScore"), "usage": d.get("usageType")}
    except Exception as e:
        LOG.warning("abuse %s: %s", ip, e)
    return {}

def main() -> None:
    import os
    env_path = load_dotenv()
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", default="enriched.json")
    ap.add_argument("--vt-key", nargs="?", const="", default=os.environ.get("VT_KEY", ""),
                    help="VirusTotal key (or set $VT_KEY). Omit flag for offline mode.")
    ap.add_argument("--abuse-key", nargs="?", const="", default=os.environ.get("ABUSE_KEY", os.environ.get("ABUSEIPDB_KEY", "")),
                    help="AbuseIPDB key (or set $ABUSE_KEY). Omit flag for offline mode.")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO)
    inp = Path(a.input)
    if not inp.exists():
        print(f"ERROR: input file not found: {inp} (pwd={Path.cwd()})")
        raise SystemExit(2)
    text = inp.read_text(errors="ignore")
    iocs = extract(text)
    LOG.info("found %d hashes, %d ips, %d domains", len(iocs["hashes"]), len(iocs["ips"]), len(iocs["domains"]))
    if env_path:
        LOG.info("loaded .env from %s", env_path)
    enriched = {"iocs": iocs, "vt": {}, "abuse": {}}
    vt_key = "" if (a.vt_key or "").startswith("paste-your-") else (a.vt_key or "")
    abuse_key = "" if (a.abuse_key or "").startswith("paste-your-") else (a.abuse_key or "")
    if vt_key:
        for h in iocs["hashes"][:20]:
            enriched["vt"][h] = vt_lookup(h, vt_key)
    if abuse_key:
        for ip in iocs["ips"][:20]:
            enriched["abuse"][ip] = abuse_lookup(ip, abuse_key)
    Path(a.out).write_text(json.dumps(enriched, indent=2))
    Path("IOCs.txt").write_text("\n".join(iocs["hashes"] + iocs["ips"] + iocs["domains"] + iocs["urls"][:50]))
    print(f"wrote {a.out} + IOCs.txt")

if __name__ == "__main__":
    main()
