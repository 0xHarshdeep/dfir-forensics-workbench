#!/bin/bash
# Enterprise DFIR & Threat Intelligence Workbench Launcher
PORTFOLIO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="$PORTFOLIO_ROOT/venv/bin/python"

if [ ! -f "$PYTHON_BIN" ]; then
    PYTHON_BIN="python3"
fi

echo "======================================================================"
echo "    LAUNCHING ENTERPRISE DFIR & THREAT INTELLIGENCE WORKBENCH         "
echo "======================================================================"
echo "[+] Starting Flask Web Console on http://127.0.0.1:5003"
echo "[+] Open http://127.0.0.1:5003 in your browser to view forensic investigation"
echo "[+] Press Ctrl+C to terminate."
echo "======================================================================"

cd "$(dirname "${BASH_SOURCE[0]}")"
"$PYTHON_BIN" dashboard/app.py
