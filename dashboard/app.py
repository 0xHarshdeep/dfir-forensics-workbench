#!/usr/bin/env python3
"""
DFIR IOC Extraction Demo Console (static UI mockup).
Reads sample IOC output (IOCs.txt / enriched.json) produced by tools/ioc_extractor.py.
Template cards contain illustrative demo values only, not a real investigation.
"""

import os
import json
import subprocess
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(__file__)
PARENT_DIR = os.path.join(BASE_DIR, "..")
IOCS_FILE = os.path.join(PARENT_DIR, "IOCs.txt")
ENRICHED_FILE = os.path.join(PARENT_DIR, "enriched.json")

def load_data():
    iocs = []
    enriched = {}
    if os.path.exists(IOCS_FILE):
        with open(IOCS_FILE, "r") as f:
            iocs = [line.strip() for line in f if line.strip()]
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
        extractor = os.path.join(PARENT_DIR, "tools", "ioc_extractor.py")
        res = subprocess.run(
            ["python3", extractor, "--input", "strings.txt", "--out", "enriched.json"],
            cwd=PARENT_DIR, capture_output=True, text=True
        )
        iocs, enriched = load_data()
        return jsonify({
            "status": "success" if res.returncode == 0 else "error",
            "output": res.stdout + res.stderr,
            "exit_code": res.returncode,
            "iocs": iocs,
            "enriched": enriched
        })
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5003, debug=False)
