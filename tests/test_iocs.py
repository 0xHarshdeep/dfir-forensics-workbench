from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfir.iocs import extract, defang, refang, stix_bundle, enrich, write_outputs
from dfir.iocs import ExtractionResult


SAMPLE = (
    "Host evil[.]example[.]com resolved to 203.0.113.99 and hxxps://evil[.]example[.]com/payload.bin "
    "hash d41d8cd98f00b204e9800998ecf8427e and "
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 "
    "mail attacker@example.org CVE-2024-12345 user@example.com 10.0.0.5"
)


def test_refang_and_extract():
    assert refang("evil[.]example[.]com hxxp://x[.]com") == "evil.example.com http://x.com"
    assert defang("https://a.com") == "hxxps://a[.]com"
    result = extract(SAMPLE)
    summary = result.as_dict()
    assert "203.0.113.99" in summary["ipv4"]
    assert "evil.example.com" in summary["domains"]
    assert "https://evil.example.com/payload.bin" in summary["urls"]
    assert "attacker@example.org" in summary["emails"]
    assert "CVE-2024-12345" in summary["cves"]
    assert len(summary["hashes"]["md5"]) == 1
    assert len(summary["hashes"]["sha256"]) == 1
    # hash fragments must not leak into hashes of wrong length
    assert all(len(h) == 32 for h in summary["hashes"]["md5"])
    # URL host is also reported as a domain


def test_private_ips_excluded_by_default_and_opt_in():
    assert "10.0.0.5" not in extract(SAMPLE).as_dict()["ipv4"]
    assert "10.0.0.5" in extract(SAMPLE, include_private=True).as_dict()["ipv4"]


def test_file_extensions_are_not_domains():
    result = extract("cat image.png and script.ps1 and host malware-c2.top")
    assert "image.png" not in result.as_dict()["domains"]
    assert "script.ps1" not in result.as_dict()["domains"]
    assert "malware-c2.top" in result.as_dict()["domains"]


def test_stix_bundle():
    bundle = stix_bundle(extract("203.0.113.5 evil.example.com"))
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    types = {obj["type"] for obj in bundle["objects"]}
    assert "ipv4-addr" in types and "domain-name" in types
    for obj in bundle["objects"]:
        assert obj["id"].count("--") == 1


def test_write_outputs_and_enrich_offline(tmp_path):
    result = extract("203.0.113.5 evil[.]example[.]com")
    payload = write_outputs(result, tmp_path / "iocs.json", tmp_path / "IOCs.txt", write_stix=True)
    assert (tmp_path / "iocs.stix.json").exists()
    assert "203.0.113.5" in (tmp_path / "IOCs.txt").read_text()
    assert payload["errors"] == []
    enriched = enrich(result)  # no keys -> no network
    assert enriched["vt"] == {} and enriched["abuse"] == {}


def test_enrich_with_mock_http_server():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if "/files/" in self.path:
                body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 7, "suspicious": 1}}}}
            else:
                body = {"data": {"abuseConfidenceScore": 88, "usageType": "Data Center", "countryCode": "US"}}
            raw = json.dumps(body).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        result = extract("203.0.113.5 " + "a" * 64)
        enriched = enrich(result, vt_key="k", abuse_key="k", vt_base=base, abuse_base=base)
        assert enriched["vt"]["a" * 64]["malicious"] == 7
        assert enriched["abuse"]["203.0.113.5"]["abuse_score"] == 88
    finally:
        server.shutdown()
