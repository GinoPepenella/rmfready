"""Advanced search (5.7): what was typed, read into words and field words.

    php                         a word: every word has to fit (in any order, upper or lower case)
    "use after free"            a phrase, as it is written
    cve:CVE-2024-4577           a field word: where to look for what follows it
    software:php version:7.4    two of them

The field words are few (`FIELDS`), and nobody has to learn one: the page's own filters write `program:`, `severity:`,
`status:` and `kind:` for the reader, and a word that has the shape of an identifier is read as that identifier without
its field word (`CVE-2024-4577`, `2024-4577`, `SV-230221r858734_rule`, `sv 230221`, `V-230221`, `cci 15`, `ac 2`,
`10.50.30.`, `10.50.30.0/24`). A field word nobody defined (`http://…`, `foo:bar`) is text, never an error.

Nothing here touches the database: it turns text into a `Query`, and the kinds (kinds.py) turn a `Query` into filters.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

MAX_LENGTH = 200            # of what is typed: more than that is cut
MAX_TERMS = 12              # words and field words that are read: more than that are left out

FIELDS = ("cve", "sv", "plugin", "host", "ip", "os", "software", "version", "control", "program", "severity", "status", "kind")
ALIASES = {
    "rule": "sv", "vuln": "sv", "v": "sv", "stig": "sv", "hostname": "host", "address": "ip", "subnet": "ip", "package": "software", "sw": "software",
    "app": "software", "ver": "version", "cci": "control", "ato": "program", "system": "program", "cat": "severity", "sev": "severity",
    "state": "status", "in": "kind", "type": "kind", "distro": "os", "distribution": "os", "platform": "os",
}
# What the page's own controls carry: they are taken out of the text and shown as the filters under the box.
FILTERS = ("program", "severity", "status", "kind")
# The families of NIST SP 800-53: two letters and a number are a control only when the letters are one of these.
FAMILIES = frozenset("AC AT AU CA CM CP IA IR MA MP PE PL PM PS PT RA SA SC SI SR".split())

_TOKEN = re.compile(r'(?:(?P<field>[A-Za-z]{1,12}):)?(?:"(?P<quoted>[^"]*)"?|(?P<bare>\S+))')
_CVE = re.compile(r"^(?:cve[-_ ]?)?(\d{4})-(\d{3,7})$", re.I)
_RULE = re.compile(r"^(s?v)[-_ ]?(\d{3,7})(?:r\d+)?(?:_rule)?$", re.I)
_CCI = re.compile(r"^cci[-_ ]?(\d{1,6})$", re.I)
_CONTROL = re.compile(r"^([a-z]{2})[-_ ]?(\d{1,2})\s*(?:\(\s*(\d{1,2})\s*\))?$", re.I)
_NUMBERISH = re.compile(r"^\d[\w()-]*$")
_ADDRESS = re.compile(r"^\d{1,3}(?:\.\d{1,3}){0,3}\.?(?:/\d{1,2})?$")


@dataclass
class Query:
    raw: str = ""
    words: list[str] = field(default_factory=list)                 # plain words and phrases, as typed
    fields: dict[str, list[str]] = field(default_factory=dict)     # field word -> its values
    ignored: list[str] = field(default_factory=list)               # field words that were typed without a value
    cut: bool = False                                              # more was typed than is read

    def values(self, name: str) -> list[str]:
        return self.fields.get(name, [])

    @property
    def searching(self) -> bool:
        """Whether anything was asked for (the filters alone ask for nothing)."""
        return bool(self.words) or any(values for name, values in self.fields.items() if name not in FILTERS)

    @property
    def used(self) -> list[str]:
        """The field words that narrow the search to what understands them (the filters are for every kind)."""
        return [name for name, values in self.fields.items() if values and name not in ("program", "kind")]

    def text(self, without: tuple = FILTERS) -> str:
        """The query written out again, without the field words the page's own controls carry."""
        parts = [_quoted(word) for word in self.words]
        for name in FIELDS:
            if name in without:
                continue
            parts += [f"{name}:{_quoted(value)}" for value in self.values(name)]
        return " ".join(parts)


def _quoted(value: str) -> str:
    return f'"{value}"' if re.search(r"\s", value) else value


def parse(text: str | None) -> Query:
    """Read what was typed. Never raises: what cannot be read as anything else is a word."""
    raw = " ".join((text or "").replace("\x00", " ").split())
    query = Query(raw=raw[:MAX_LENGTH], cut=len(raw) > MAX_LENGTH)
    tokens: list[tuple[str, str, bool]] = []                       # (field or '', value, quoted)
    for match in _TOKEN.finditer(query.raw):
        name, quoted, bare = (match["field"] or "").lower(), match["quoted"], match["bare"]
        name = ALIASES.get(name, name)
        if name and name not in FIELDS:                            # "http://host", "foo:bar": not a field word, so text
            tokens.append(("", match.group(0).replace('"', ""), False))
            continue
        if quoted is not None:
            value = " ".join(quoted.split())
            if value:
                tokens.append((name, value, True))
            elif name:
                query.ignored.append(name)
            continue
        # a bare word that ends in a colon may be a field word left without its value ("cve:")
        left = ALIASES.get(bare[:-1].lower(), bare[:-1].lower()) if bare.endswith(":") else ""
        if not name and left in FIELDS:
            query.ignored.append(left)
            continue
        tokens.append((name, bare.strip('"'), False))
    # "sv 230221", "cve 2024-4577", "cci 15", "ac 2", "plugin 19506": an identifier typed in two words is one
    joined: list[tuple[str, str, bool]] = []
    skip = False
    for position, (name, value, quoted) in enumerate(tokens):
        if skip:
            skip = False
            continue
        following = tokens[position + 1] if position + 1 < len(tokens) else None
        if not name and not quoted and following and not following[0] and not following[2] and _NUMBERISH.match(following[1]):
            low = value.lower()
            if low == "plugin" and following[1].isdigit():
                joined.append(("plugin", following[1], False))
                skip = True
                continue
            if low in ("sv", "v", "cve", "cci") or (value.upper() in FAMILIES and re.match(r"^\d{1,2}(\(\d{1,2}\))?$", following[1])):
                joined.append(("", f"{value}-{following[1]}", False))
                skip = True
                continue
        joined.append((name, value, quoted))
    for name, value, _quoted_ in joined[:MAX_TERMS]:
        if not value:
            continue
        if name:
            query.fields.setdefault(name, []).append(value)
        else:
            query.words.append(value)
    query.cut = query.cut or len(joined) > MAX_TERMS
    return query


# --------------------------------------------------------------------------- #
# Identifiers, whichever way they are typed
# --------------------------------------------------------------------------- #
def cve_id(word: str) -> str:
    """'cve-2024-4577', 'CVE 2024-4577', '2024-4577' -> 'CVE-2024-4577' ('' when it is not one)."""
    match = _CVE.match((word or "").strip())
    return f"CVE-{match[1]}-{match[2]}" if match and 1990 <= int(match[1]) <= 2100 else ""


def rule_number(word: str, bare: bool = False) -> str:
    """'SV-230221r858734_rule', 'sv 230221', 'V-230221' -> '230221'; with `bare`, '230221' as well."""
    text = (word or "").strip()
    match = _RULE.match(text)
    if match:
        return match[2]
    return text if bare and text.isdigit() and 3 <= len(text) <= 7 else ""


def cci_id(word: str) -> str:
    """'cci-15', 'CCI 000015' -> 'CCI-000015'."""
    match = _CCI.match((word or "").strip())
    return f"CCI-{int(match[1]):06d}" if match else ""


def control_id(word: str, loose: bool = False) -> str:
    """'ac-2', 'AC 2 (1)' -> 'AC-2', 'AC-2(1)' ('' when the two letters are not a family of SP 800-53). Without a mark
    between the letters and the number ('sc01', 'ma12') it is a control only where a control was asked for (`loose`,
    the field word `control:`): written so, it is far more often the name of a machine."""
    text = (word or "").strip()
    match = _CONTROL.match(text)
    if not match or match[1].upper() not in FAMILIES or (not loose and text[2:3].isdigit()):
        return ""
    return f"{match[1].upper()}-{int(match[2])}" + (f"({int(match[3])})" if match[3] else "")


def address(word: str) -> dict | None:
    """What an address, the start of one or a subnet stands for: {"exact": [...]} or {"starts": [...]}, else None.

    '10.50.30.21' is that address; '10.50.30.' and '10.50.30' are everything that begins so; '10.50.30.0/24' and
    '10.50.0.0/20' are the addresses of the subnet, said as the fewest beginnings that cover it (never more than 256)."""
    text = (word or "").strip()
    if not _ADDRESS.match(text) or not any(ch == "." for ch in text) and "/" not in text:
        return None
    if "/" in text:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return None
        if net.version != 4:
            return None
        octets = str(net.network_address).split(".")
        if net.prefixlen in (8, 16, 24):                                         # a whole octet: one beginning says it
            return {"starts": [".".join(octets[:net.prefixlen // 8]) + "."]}
        if net.prefixlen > 24:
            return {"exact": [str(host) for host in net]}                       # at most 128
        step = 16 if net.prefixlen >= 16 else (8 if net.prefixlen >= 8 else 0)
        if not step:
            return {"starts": [f"{first}." for first in range(256)]} if net.prefixlen == 0 else \
                {"starts": [f"{int(sub.network_address) >> 24}." for sub in net.subnets(new_prefix=8)]}
        keep = 3 if step == 16 else 2
        subs = net.subnets(new_prefix=24 if step == 16 else 16)
        return {"starts": [".".join(str(sub.network_address).split(".")[:keep]) + "." for sub in subs]}
    parts = [part for part in text.split(".") if part != ""]
    if any(int(part) > 255 for part in parts):
        return None
    if len(parts) == 4 and not text.endswith("."):
        return {"exact": [".".join(str(int(part)) for part in parts)]}
    return {"starts": [".".join(str(int(part)) for part in parts) + "."]}


# severity: what a word of it means for a scan finding (Nessus 1..4) and for a STIG finding or POA&M item (CAT 1..3)
SEVERITIES = {
    "cat1": ((3, 4), 1), "cati": ((3, 4), 1), "1": ((3, 4), 1), "i": ((3, 4), 1), "serious": ((3, 4), 1),
    "critical": ((4,), 1), "crit": ((4,), 1), "high": ((3,), 1),
    "cat2": ((2,), 2), "catii": ((2,), 2), "2": ((2,), 2), "ii": ((2,), 2), "medium": ((2,), 2), "moderate": ((2,), 2),
    "cat3": ((1,), 3), "catiii": ((1,), 3), "3": ((1,), 3), "iii": ((1,), 3), "low": ((1,), 3),
}
# ... and the one name each is kept under (the values of the filter under the box)
SEVERITY_KEY = {"cat1": "cat1", "cati": "cat1", "1": "cat1", "i": "cat1", "serious": "cat1", "critical": "critical", "crit": "critical", "high": "high",
                "cat2": "cat2", "catii": "cat2", "2": "cat2", "ii": "cat2", "medium": "cat2", "moderate": "cat2",
                "cat3": "cat3", "catiii": "cat3", "3": "cat3", "iii": "cat3", "low": "cat3"}
SEVERITY_CHOICES = [("", "Any severity"), ("cat1", "CAT I (critical and high)"), ("critical", "Critical only"), ("high", "High only"),
                    ("cat2", "CAT II (medium)"), ("cat3", "CAT III (low)")]

# status: "" is what is still there (the default)
STATES = {
    "": "", "present": "", "there": "",
    "open": "open", "o": "open",
    "nr": "nr", "notreviewed": "nr", "not-reviewed": "nr", "unreviewed": "nr",
    "accepted": "accepted", "riskaccepted": "accepted", "risk-accepted": "accepted", "ra": "accepted",
    "poam": "poam", "poa&m": "poam", "planned": "poam",
    "fixed": "fixed", "closed": "fixed", "completed": "fixed", "nf": "fixed", "resolved": "fixed",
    "any": "any", "all": "any",
}
STATE_CHOICES = [("", "Still there"), ("open", "Open"), ("nr", "Not reviewed"), ("accepted", "Risk accepted or on the POA&M"), ("poam", "On the POA&M"),
                 ("fixed", "Fixed or closed"), ("any", "Any state")]


def severity_key(word: str) -> str:
    return SEVERITY_KEY.get(re.sub(r"[\s_-]+", "", (word or "").lower()), "")


def state_key(word: str) -> str | None:
    """The state a word names, or None when it names none ('' is a state: what is still there)."""
    return STATES.get(re.sub(r"\s+", "", (word or "").lower()))
