"""Holding a device's configuration to rules that are written as data.

A rule belongs to a requirement of a checklist template (`params["rules"]`), so an administrator adds, changes and
removes rules in the template editor and no code changes. A rule is

    {"id": "ssh-v2", "title": "SSH version 2 only", "require": [pattern, ...], "forbid": [pattern, ...]}

and it passes when every pattern of `require` matches at least one line of the configuration and no pattern of `forbid`
matches any. A pattern is a regular expression tried against each line, without the spaces the line is indented by and
without regard to case.

What this can and cannot say. It reads what the configuration states. A setting that is in force because it is the
default of that software release is not stated, so a rule that asks for it does not pass: that is a line for a person
to look at, not proof that the device is wrong, and a reviewer may record that the device meets the requirement by
another means (deployment/evaluate.py lets a reviewer's assessment stand over a rule that did not pass). A rule that
passes says the line is there, which is what the requirement asks.

A result keeps the numbers of the lines that decided it and never their text: the line that fails "no password in
clear" is the password. The configuration itself stays in the evidence repository, sealed.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_RULES = 80
MAX_PATTERN = 400
MAX_LINES_KEPT = 12


class RuleProblem(ValueError):
    """A rule that cannot be used, with the reason in words (what the template editor shows)."""


@dataclass
class Outcome:
    rule: str
    title: str
    passed: bool
    detail: str
    lines: list[int] = field(default_factory=list)


def check(rules) -> list[dict]:
    """A requirement's rules as they are stored: every one well formed, every pattern one that compiles. Raises RuleProblem."""
    if rules in (None, ""):
        return []
    if not isinstance(rules, list):
        raise RuleProblem("The rules are a list: one entry for each rule.")
    if len(rules) > MAX_RULES:
        raise RuleProblem(f"A requirement takes at most {MAX_RULES} rules.")
    out, seen = [], set()
    for number, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            raise RuleProblem(f"Rule {number} is not a rule: it needs an id, a title, and patterns to require or to forbid.")
        ident = re.sub(r"[^a-z0-9-]+", "-", str(rule.get("id") or "").strip().lower()).strip("-")[:60]
        title = str(rule.get("title") or "").strip()[:200]
        if not ident or not title:
            raise RuleProblem(f"Rule {number} needs an id and a title.")
        if ident in seen:
            raise RuleProblem(f"Two rules are called {ident}.")
        seen.add(ident)
        found = {"id": ident, "title": title}
        for part in ("require", "forbid"):
            patterns = rule.get(part) or []
            if isinstance(patterns, str):
                patterns = [patterns]
            if not isinstance(patterns, list):
                raise RuleProblem(f"Rule {ident}: {part} is a list of patterns.")
            kept = []
            for pattern in patterns:
                pattern = str(pattern).strip()
                if not pattern:
                    continue
                if len(pattern) > MAX_PATTERN:
                    raise RuleProblem(f"Rule {ident}: a pattern is longer than {MAX_PATTERN} characters.")
                try:
                    re.compile(pattern, re.I)
                except re.error as exc:
                    raise RuleProblem(f"Rule {ident}: “{pattern}” is not a pattern that can be read ({exc}).") from exc
                kept.append(pattern)
            if kept:
                found[part] = kept
        if "require" not in found and "forbid" not in found:
            raise RuleProblem(f"Rule {ident} neither requires nor forbids anything.")
        out.append(found)
    return out


def lines_of(text: str) -> list[str]:
    """A configuration as the lines the rules are tried against: what a device prints, without its indentation, without
    the lines that are only decoration ("!", an empty line), and without what a terminal log puts around it."""
    return [line.strip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _numbers(found: list[int]) -> str:
    shown = ", ".join(str(number) for number in found[:6])
    return f"line{'s' if len(found) != 1 else ''} {shown}" + (f" and {len(found) - 6} more" if len(found) > 6 else "")


def evaluate(text: str, rules: list[dict]) -> list[Outcome]:
    """Hold a configuration's text to rules (already checked). One outcome a rule, in the rules' order."""
    lines = lines_of(text)
    out = []
    for rule in rules:
        missing, forbidden, hits = [], [], []
        for pattern in rule.get("require", []):
            wanted = re.compile(pattern, re.I)
            found = [number for number, line in enumerate(lines, 1) if line and wanted.search(line)]
            if found:
                hits += found[:3]
            else:
                missing.append(pattern)
        for pattern in rule.get("forbid", []):
            unwanted = re.compile(pattern, re.I)
            forbidden += [number for number, line in enumerate(lines, 1) if line and unwanted.search(line)]
        forbidden = sorted(set(forbidden))
        if forbidden:
            out.append(Outcome(rule["id"], rule["title"], False, f"What it forbids is on {_numbers(forbidden)}.", forbidden[:MAX_LINES_KEPT]))
        elif missing:
            count = len(rule.get("require", []))
            out.append(Outcome(rule["id"], rule["title"], False,
                               "No line states it." if count == 1 else f"{len(missing)} of the {count} lines it asks for are not stated.", []))
        else:
            hits = sorted(set(hits))
            out.append(Outcome(rule["id"], rule["title"], True, f"Stated on {_numbers(hits)}." if hits else "Nothing it forbids is in the configuration.", hits[:MAX_LINES_KEPT]))
    return out


def is_configuration(text: str) -> bool:
    """Does a file hold a configuration at all (as against a scan of a network, or a table)? The rules are only tried on
    one: a file with no configuration in it would fail every rule that requires a line, and that would say nothing."""
    lines = [line for line in lines_of(text) if line and not line.startswith("!")]
    if len(lines) < 5:
        return False
    words = sum(1 for line in lines[:4000] if re.match(r"^(hostname|interface|line (vty|con)|aaa|ip |no ip |ntp |logging |snmp-server|username|feature |vlan |router |set |config )", line, re.I))
    return words >= 3
