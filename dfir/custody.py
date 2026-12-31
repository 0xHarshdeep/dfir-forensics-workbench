"""Evidence hashing, manifest verification and chain-of-custody logging."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def sha256_file(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(evidence_dir: Path) -> dict:
    entries = []
    for path in sorted(p for p in evidence_dir.rglob("*") if p.is_file()):
        entries.append({
            "path": path.relative_to(evidence_dir).as_posix(),
            "size": path.stat().st_size,
            "sha256": sha256_file(path),
        })
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "algorithm": "sha256",
        "files": entries,
    }


def write_manifest(evidence_dir: Path, manifest_path: Path) -> dict:
    manifest = build_manifest(evidence_dir)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def verify_manifest(evidence_dir: Path, manifest_path: Path) -> dict:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected = {entry["path"]: entry for entry in manifest.get("files", [])}
    actual_paths = {p.relative_to(evidence_dir).as_posix(): p
                    for p in evidence_dir.rglob("*") if p.is_file()}
    missing = sorted(set(expected) - set(actual_paths))
    added = sorted(set(actual_paths) - set(expected))
    changed = []
    for rel, entry in expected.items():
        path = actual_paths.get(rel)
        if not path:
            continue
        if path.stat().st_size != entry["size"] or sha256_file(path) != entry["sha256"]:
            changed.append(rel)
    return {
        "ok": not (missing or added or changed),
        "missing": missing,
        "added": added,
        "changed": changed,
        "checked": len(expected),
    }


def append_custody(log_path: Path, action: str, actor: str, target: str = "", note: str = "") -> dict:
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "action": action,
        "actor": actor,
        "target": target,
        "note": note,
    }
    previous = ""
    if log_path.exists():
        lines = [l for l in log_path.read_text(encoding="utf-8").splitlines() if l.strip()]
        if lines:
            previous = json.loads(lines[-1]).get("entry_hash", "")
    import hashlib
    entry["prev_hash"] = previous
    payload = json.dumps({k: v for k, v in entry.items() if k != "entry_hash"}, sort_keys=True)
    entry["entry_hash"] = hashlib.sha256((previous + payload).encode()).hexdigest()
    with log_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry) + "\n")
    return entry


def verify_custody_chain(log_path: Path) -> dict:
    import hashlib
    previous = ""
    checked = 0
    if not log_path.exists():
        return {"ok": True, "checked": 0, "broken_at": None}
    for i, line in enumerate(log_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        entry = json.loads(line)
        claimed = entry.pop("entry_hash", None)
        if entry.get("prev_hash") != previous:
            return {"ok": False, "checked": checked, "broken_at": i, "reason": "prev_hash mismatch"}
        payload = json.dumps(entry, sort_keys=True)
        expected = hashlib.sha256((previous + payload).encode()).hexdigest()
        if claimed != expected:
            return {"ok": False, "checked": checked, "broken_at": i, "reason": "entry_hash mismatch"}
        previous = claimed
        checked += 1
    return {"ok": True, "checked": checked, "broken_at": None}
