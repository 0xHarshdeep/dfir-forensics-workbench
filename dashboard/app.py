#!/usr/bin/env python3
"""
Enterprise Digital Forensics, Incident Response (DFIR) & Threat Intel Workbench
Live interactive dashboard displaying Volatility 3 memory artifacts,
in-memory Cobalt Strike Beacon analysis, automated IOC extraction, CTI reputation scoring,
and NIST SP 800-61 Rev 2 incident lifecycle tracking.
"""

import os
import json
import subprocess
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(__file__)
PARENT_DIR = os.path.join(BASE_DIR, "..")
IOCS_FILE = os.path.join(PARENT_DIR, "extracted_iocs.json")
ENRICHED_FILE = os.path.join(PARENT_DIR, "enriched_threat_intel.json")

def load_data():
    iocs = {}
    enriched = []
    if os.path.exists(IOCS_FILE):
        with open(IOCS_FILE, "r") as f:
            iocs = json.load(f)
    if os.path.exists(ENRICHED_FILE):
        with open(ENRICHED_FILE, "r") as f:
            enriched = json.load(f)
    return iocs, enriched

@app.route("/")
def index():
    iocs, enriched = load_data()
    return render_template("index.html", iocs=iocs, enriched=enriched)

@app.route("/api/data")
def get_data():
    iocs, enriched = load_data()
    return jsonify({"iocs": iocs, "enriched": enriched})

@app.route("/api/run-pipeline", methods=["POST"])
def run_pipeline():
    try:
        extractor = os.path.join(PARENT_DIR, "scripts", "ioc_extractor.py")
        enricher = os.path.join(PARENT_DIR, "scripts", "threat_enricher.py")
        res1 = subprocess.run(["python3", extractor], capture_output=True, text=True)
        res2 = subprocess.run(["python3", enricher], capture_output=True, text=True)
        iocs, enriched = load_data()
        return jsonify({
            "status": "success",
            "output": res1.stdout + "\n" + res2.stdout,
            "iocs": iocs,
            "enriched": enriched
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5003, debug=False)
