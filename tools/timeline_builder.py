"""Timeline builder: merges KAPE/Autopsy CSVs + Volatility output into sorted timeline.
Expects CSVs with at least a datetime column (Created/Accessed/Modified/EventTime).
Usage: python timeline_builder.py --csv prefetch.csv mft.csv evtx.csv --out timeline.csv
"""
from __future__ import annotations
import argparse, csv
from datetime import datetime
from pathlib import Path

CANDIDATES = ["EventTime", "Created", "Created0x10", "Modified", "LastWrite", "Timestamp", "Time", "Date"]

def parse_dt(s: str) -> datetime | None:
    s = (s or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%m/%d/%Y %H:%M:%S",
                "%Y-%m-%d %H:%M:%S.%f", "%d-%m-%Y %H:%M:%S"):
        try: return datetime.strptime(s[:19], fmt)
        except ValueError: continue
    try: return datetime.fromisoformat(s)
    except ValueError: return None

def load(p: Path) -> list[dict]:
    rows = []
    with p.open(newline="", errors="ignore") as f:
        for r in csv.DictReader(f):
            dt = next((parse_dt(r.get(c, "")) for c in CANDIDATES if r.get(c)), None)
            rows.append({"_time": dt or datetime.max, "_src": p.name, **r})
    return rows

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", nargs="+", required=True)
    ap.add_argument("--out", default="timeline.csv")
    a = ap.parse_args()
    all_rows: list[dict] = []
    for c in a.csv:
        all_rows.extend(load(Path(c)))
    all_rows.sort(key=lambda r: r["_time"])
    keys = ["_time", "_src"] + sorted({k for r in all_rows for k in r if not k.startswith("_")})[:20]
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
        w.writeheader(); w.writerows(all_rows)
    print(f"wrote {a.out} ({len(all_rows)} events)")

if __name__ == "__main__":
    main()
