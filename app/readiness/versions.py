"""Holding a version against what the Configuration Control Board approved.

`approved` is what a person typed on the baseline: one or more of these, separated by commas or semicolons

    10.7.19         that version (written however the product writes it: 17.09.04a is 17.9.4a)
    10.7.*          any version that begins so (also 10.7.x)
    >= 9.2.1        that version or a later one (also >, <=, <)
    V2R7            a STIG's version and release (also "Version 2, Release 7"); >= V2R7 for "or later"

`satisfies(found, approved)` is True, False, or None where there is nothing to hold it against (no approved version was
entered, or the version found cannot be read).
"""
from __future__ import annotations

import re

_STIG = re.compile(r"^\s*(?:v(?:ersion)?\s*)?(\d+)\s*[,;]?\s*r(?:elease)?\s*(\d+)\s*$", re.I)
_OP = re.compile(r"^\s*(>=|<=|>|<|=)?\s*(.+?)\s*$")
_PART = re.compile(r"\d+|[a-z]+", re.I)


def stig_release(text: str) -> tuple[int, int] | None:
    """'V2R7', 'Version 2, Release 7', 'v2 r7' -> (2, 7)"""
    found = _STIG.match(text or "")
    return (int(found.group(1)), int(found.group(2))) if found else None


def key(version: str) -> tuple:
    """A version as something that can be compared: numbers as numbers, letters as letters, leading zeros dropped.

    '17.09.04a' -> (17, 9, 4, 'a'); '08.0.95hT211' -> (8, 0, 95, 'ht', 211); '15.2(7)E7' -> (15, 2, 7, 'e', 7)
    """
    parts = []
    for part in _PART.findall(version or ""):
        parts.append(int(part) if part.isdigit() else part.lower())
    return tuple(parts)


def _compare(a: tuple, b: tuple) -> int:
    """-1, 0 or 1. A number sorts after a letter at the same place (1.0 is later than 1.0rc), a longer version after its
    prefix (9.2.1 is later than 9.2) unless what follows is only zeros."""
    for x, y in zip(a, b):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        if isinstance(x, str) and isinstance(y, str):
            return -1 if x < y else 1
        return 1 if isinstance(x, int) else -1
    rest_a, rest_b = a[len(b):], b[len(a):]
    if any(part != 0 for part in rest_a):
        return 1
    if any(part != 0 for part in rest_b):
        return -1
    return 0


def specs(approved: str) -> list[str]:
    return [part.strip() for part in re.split(r"[,;\n]+", approved or "") if part.strip()]


def _one(found: str, spec: str) -> bool | None:
    operator, wanted = _OP.match(spec).groups()
    release, wanted_release = stig_release(found), stig_release(wanted)
    if wanted_release is not None:
        if release is None:
            return None
        order = (release > wanted_release) - (release < wanted_release)
    else:
        if re.search(r"[*x]$", wanted, re.I) and not operator:
            prefix = key(re.sub(r"[.\-_ ]*[*x]$", "", wanted, flags=re.I))
            mine = key(found)
            if not prefix or len(mine) < len(prefix) or mine[:len(prefix) - 1] != prefix[:-1]:
                return False if mine else None
            last, theirs = mine[len(prefix) - 1], prefix[-1]
            # "10.7.*" is not 10.70; "8.0.95h*" is 8.0.95hT211; "10.7.0.61*" (no dot before the star) is 10.7.0.6149
            if isinstance(theirs, int):
                open_ended = not re.search(r"[.\-_ ][*x]$", wanted, re.I)
                return last == theirs or (open_ended and isinstance(last, int) and str(last).startswith(str(theirs)))
            return isinstance(last, str) and last.startswith(theirs)
        mine, theirs = key(found), key(wanted)
        if not any(isinstance(part, int) for part in mine) or not any(isinstance(part, int) for part in theirs):
            return None
        order = _compare(mine, theirs)
    return {">=": order >= 0, "<=": order <= 0, ">": order > 0, "<": order < 0}.get(operator or "=", order == 0)


def satisfies(found: str, approved: str) -> bool | None:
    """Whether a version is one the board approved (None: nothing approved was entered, or the version cannot be read)."""
    wanted = specs(approved)
    if not wanted or not (found or "").strip():
        return None
    answers = [_one(found.strip(), spec) for spec in wanted]
    if any(answer is True for answer in answers):
        return True
    return False if any(answer is False for answer in answers) else None
