"""CLI: `python -m dfir <command>`."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .case import Case
from .custody import verify_custody_chain, verify_manifest
from .iocs import extract_file


def _case(args: argparse.Namespace) -> Case:
    return Case(Path(args.case).resolve())


def cmd_init(args: argparse.Namespace) -> int:
    case = _case(args)
    manifest = case.init(actor=args.actor)
    print(f"sealed {len(manifest['files'])} evidence files in {case.root}")
    return 0


def cmd_extract(args: argparse.Namespace) -> int:
    case = _case(args)
    payload = case.extract(include_private=args.include_private,
                           vt_key=args.vt_key or "", abuse_key=args.abuse_key or "",
                           write_stix=not args.no_stix)
    print(json.dumps(payload["iocs"], indent=2))
    return 0


def cmd_timeline(args: argparse.Namespace) -> int:
    case = _case(args)
    events = case.timeline()
    print(f"wrote {len(events)} events to {case.out / 'timeline.csv'}")
    return 0


def cmd_yara(args: argparse.Namespace) -> int:
    case = _case(args)
    results = case.yara(Path(args.rules).resolve())
    matches = sum(len(r["matches"]) for r in results)
    print(json.dumps(results, indent=2))
    print(f"{matches} matches", file=sys.stderr)
    return 0


def cmd_volatility(args: argparse.Namespace) -> int:
    case = _case(args)
    result = case.volatility(Path(args.json).resolve())
    print(json.dumps({"rows": result["rows"], "alerts": result["alerts"]}, indent=2))
    return 0


def cmd_strings(args: argparse.Namespace) -> int:
    case = _case(args)
    print(json.dumps(case.strings(), indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    case = _case(args)
    result = case.verify()
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


def cmd_report(args: argparse.Namespace) -> int:
    case = _case(args)
    path = case.report()
    print(f"wrote {path}")
    return 0


def cmd_custody_add(args: argparse.Namespace) -> int:
    case = _case(args)
    entry = case.add_custody(args.action, args.actor, args.target, args.note)
    print(json.dumps(entry, indent=2))
    return 0


def cmd_inspect(args: argparse.Namespace) -> int:
    case = _case(args)
    print(json.dumps(case.load_state(), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="dfir", description="DFIR investigation workbench")
    ap.add_argument("--case", default="cases/demo")
    sub = ap.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init")
    init.add_argument("--actor", default="analyst")
    init.set_defaults(func=cmd_init)

    extract = sub.add_parser("extract")
    extract.add_argument("--include-private", action="store_true")
    extract.add_argument("--vt-key", default="")
    extract.add_argument("--abuse-key", default="")
    extract.add_argument("--no-stix", action="store_true")
    extract.set_defaults(func=cmd_extract)

    sub.add_parser("timeline").set_defaults(func=cmd_timeline)

    yara = sub.add_parser("yara")
    yara.add_argument("--rules", default="yara/malware_detect.yar")
    yara.set_defaults(func=cmd_yara)

    vol = sub.add_parser("volatility")
    vol.add_argument("--json", required=True)
    vol.set_defaults(func=cmd_volatility)

    sub.add_parser("strings").set_defaults(func=cmd_strings)
    sub.add_parser("verify").set_defaults(func=cmd_verify)
    sub.add_parser("report").set_defaults(func=cmd_report)
    sub.add_parser("inspect").set_defaults(func=cmd_inspect)

    cust = sub.add_parser("custody-add")
    cust.add_argument("--action", required=True)
    cust.add_argument("--actor", default="analyst")
    cust.add_argument("--target", default="")
    cust.add_argument("--note", default="")
    cust.set_defaults(func=cmd_custody_add)

    # standalone quick commands for single files
    quick_extract = sub.add_parser("ioc-file")
    quick_extract.add_argument("--input", required=True)
    quick_extract.set_defaults(func=lambda a: _quick_extract(a))

    quick_verify = sub.add_parser("verify-files")
    quick_verify.add_argument("--evidence", required=True)
    quick_verify.add_argument("--manifest", required=True)
    quick_verify.set_defaults(func=lambda a: _quick_verify(a))

    return ap


def _quick_extract(args: argparse.Namespace) -> int:
    result = extract_file(Path(args.input).resolve())
    print(json.dumps(result.as_dict(), indent=2))
    return 0


def _quick_verify(args: argparse.Namespace) -> int:
    result = verify_manifest(Path(args.evidence).resolve(), Path(args.manifest).resolve())
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    sys.exit(args.func(args))


if __name__ == "__main__":
    main()
