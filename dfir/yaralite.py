"""A small, honest YARA-subset engine (stdlib only).

Supports `rule NAME { meta: ... strings: $a = "text" [nocase|wide|ascii] ... condition: ... }`
with `all of them`, `any of them`, `N of them`, `$a and $b`, `$a or $b`, `not $a`.
It is NOT a full YARA implementation: no modules, no regex, no hex jumps.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

RULE_RE = re.compile(r"rule\s+(\w+)\s*\{(.*?)\}", re.S)
STRING_RE = re.compile(r'(\$\w+)\s*=\s*"((?:[^"\\]|\\.)*)"([^\n]*)')
META_RE = re.compile(r'^\s*(\w+)\s*=\s*"([^"]*)"', re.M)


@dataclass
class Rule:
    name: str
    meta: dict[str, str] = field(default_factory=dict)
    strings: dict[str, list[tuple[bytes, bool]]] = field(default_factory=dict)  # $id -> [(bytes, nocase), ...]
    condition: str = "any of them"

    def evaluate(self, data: bytes) -> bool:
        hits: dict[str, bool] = {}
        lowered = data.lower()
        for sid, forms in self.strings.items():
            hits[sid] = any((needle.lower() in lowered) if nocase else (needle in data)
                            for needle, nocase in forms)
        return _eval_condition(self.condition, hits)


def _eval_condition(condition: str, hits: dict[str, bool]) -> bool:
    cond = condition.strip()
    total = len(hits)
    match = re.fullmatch(r"(\d+|all|any)\s+of\s+them", cond, re.I)
    if match:
        token = match.group(1).lower()
        needed = total if token == "all" else (1 if token == "any" else int(token))
        return sum(1 for v in hits.values() if v) >= needed
    # replace $vars with booleans, then safe boolean eval
    expr = cond
    for sid, value in hits.items():
        expr = re.sub(rf"{re.escape(sid)}\b", "True" if value else "False", expr)
    expr = re.sub(r"\bnot\b", "not", expr, flags=re.I)
    expr = re.sub(r"\band\b", "and", expr, flags=re.I)
    expr = re.sub(r"\bor\b", "or", expr, flags=re.I)
    if not re.fullmatch(r"[()\sTrueFalsenotandor]+", expr):
        return False
    try:
        return bool(eval(expr, {"__builtins__": {}}, {}))  # noqa: S307 - sanitised to booleans/operators
    except Exception:
        return False


def parse_rules(text: str) -> list[Rule]:
    rules: list[Rule] = []
    for match in RULE_RE.finditer(text):
        name, body = match.group(1), match.group(2)
        meta = {k: v for k, v in META_RE.findall(body.split("strings:")[0] if "strings:" in body else "")}
        strings: dict[str, list[tuple[bytes, bool]]] = {}
        for sid, literal, mods in STRING_RE.findall(body):
            raw = literal.encode("utf-8").decode("unicode_escape").encode("latin-1")
            nocase = "nocase" in mods
            forms: list[tuple[bytes, bool]] = []
            want_wide = "wide" in mods
            want_ascii = ("ascii" in mods) or not want_wide
            if want_ascii:
                forms.append((raw, nocase))
            if want_wide:
                forms.append((raw.decode("latin-1").encode("utf-16le"), nocase))
            strings[sid] = forms
        cond_match = re.search(r"condition:\s*(.+)", body, re.S)
        condition = cond_match.group(1).strip().splitlines()[0] if cond_match else "any of them"
        rules.append(Rule(name=name, meta=meta, strings=strings, condition=condition))
    return rules


def load_rules(path: Path) -> list[Rule]:
    return parse_rules(path.read_text(encoding="utf-8"))


def scan_bytes(data: bytes, rules: list[Rule]) -> list[dict]:
    matches = []
    for rule in rules:
        if not rule.strings:
            continue
        if rule.evaluate(data):
            lowered = data.lower()
            matched = [sid for sid, forms in rule.strings.items()
                       if any((needle.lower() in lowered) if nocase else (needle in data)
                              for needle, nocase in forms)]
            matches.append({"rule": rule.name, "meta": rule.meta, "strings": matched})
    return matches


def scan_file(path: Path, rules: list[Rule]) -> list[dict]:
    return scan_bytes(path.read_bytes(), rules)
