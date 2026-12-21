"""The host firewall of a program: which product it is, and what is read of it on each host.

On most hosts the firewall is the operating system's own (Windows Firewall; firewalld, nftables or ufw on Linux), and a
host scan reads whether it is on (collect/security.py). Where Trellix Endpoint Security Firewall is the host firewall,
managed by ePO, Windows Firewall is switched off on purpose: a scan that reads "off" there has read the wrong product.

So a program (an ATO) says which product its host firewall is. One setting with two values, kept in core.Setting under a
key of the program's own (no table of its own, no migration), set by its ISSO on the Trellix ePO page, written to the
audit log and to the history, where it can be undone like any other change (core/undo.py).

The setting says where to look. It never says what the answer is: nothing here marks a host as covered, and there is
no text a person can enter that turns a reading good. With the setting on ePO, a host's firewall is

    in place      where ePO lists the firewall module of Endpoint Security on the host AND the host's agent reports to
                  ePO (inside the server's "not communicating after" days)
    as the operating system's firewall is, where ePO lists no firewall module on the host: on is good, off is not, and
                  the words say that both were looked at
    not verified  where ePO lists the module and has not heard from the agent in that time, and the operating system's
                  firewall is not on either

What ePO is read for is the module's presence: its product list (EPOProductPropertyProducts, epo/client.py) names the
products installed on a system and their versions. Whether the module is enabled, and what its policy lets through, is
not read: no table and column for that is taken on trust here, and the pages say that it is the presence that is read.
ePO SaaS gives no product list for a device, so under it every host is read from its operating system's firewall.
"""
from __future__ import annotations

from datetime import datetime, timezone as dt_timezone

from django.utils import timezone

from core.models import Setting

OS, EPO = "os", "epo"
SETTING = "host_firewall:{}"            # core.Setting: one row per program, by its id (core/undo.py puts it back by the same key)
# The choice, in the words of the form: (value, what it is, what is read).
CHOICES = (
    (OS, "The operating system's own firewall",
     "Windows Firewall on Windows; firewalld, nftables or ufw on Linux. Read from each host by a host scan."),
    (EPO, "Trellix Endpoint Security Firewall, managed by ePO",
     "Read from ePO: in place on a host where ePO lists the firewall module on it and its agent reports to ePO. "
     "On a host where ePO lists no firewall module, the operating system's firewall is read instead."),
)
NAME = {OS: "the operating system's own firewall", EPO: "Trellix Endpoint Security Firewall, managed by ePO"}
# The firewall modules of Endpoint Security, by the names epo/client.py gives the products ePO lists (PRODUCT_NAMES).
MODULES = ("Endpoint Security Firewall", "Endpoint Security for Linux Firewall")
PRESENCE = "What ePO is read for is that the module is installed on the system (its product list), not whether it is enabled."
_EPOCH = datetime(1970, 1, 1, tzinfo=dt_timezone.utc)


# --------------------------------------------------------------------------- #
# The setting
# --------------------------------------------------------------------------- #
def stored(system_id) -> dict:
    """What is on file for a program: {'product', 'by', 'at'}, {} while nobody has chosen."""
    if not system_id:
        return {}
    found = Setting.get(SETTING.format(system_id), {})
    return found if isinstance(found, dict) else {}


def product(system_id) -> str:
    """'os' (the default) or 'epo': the product that is the host firewall of a program."""
    return EPO if stored(system_id).get("product") == EPO else OS


def choose(system, value: str, by: str = "") -> None:
    """Keep the choice. The caller records it in the history and in the audit log (epo/views.py)."""
    if value not in NAME:
        raise ValueError(f"{value!r} is not a host firewall that can be chosen.")
    Setting.put(SETTING.format(system.pk), {"product": value, "by": by[:150], "at": timezone.now().isoformat(timespec="seconds")})


# --------------------------------------------------------------------------- #
# What ePO says of one system
# --------------------------------------------------------------------------- #
def module_of(endpoint) -> tuple[str, str] | None:
    """(name, version) of the firewall module ePO lists on a system, None when it lists none."""
    products = endpoint.products if isinstance(endpoint.products, dict) else {}
    for name in MODULES:
        if name in products:
            return name, str(products[name] or "").strip()
    return None


def reporting(endpoint, now=None) -> bool:
    """Whether ePO manages the system and has heard from its agent inside the server's days."""
    return endpoint.managed is not False and endpoint.communicating(now) is True


def _best(rows: list, now):
    """Of the systems ePO holds for one asset (two servers may hold it), the one that says most for it."""
    return max(rows, key=lambda row: (module_of(row) is not None, reporting(row, now), row.last_update or _EPOCH, row.pk)) if rows else None


def _day(when) -> str:
    local = timezone.localtime(when)
    return f"{local.day} {local:%b %Y}"


class Reader:
    """Reads the host firewall of one program's hosts where the program says it is.

    A host is read by the choice of the program it belongs to, wherever it is shown. A page of many hosts hands
    collect/security.py `answers` a `Readers`, so that the setting and ePO's systems are asked for once a program."""

    def __init__(self, system_id, *, now=None):
        self.system_id = system_id
        self.product = product(system_id)
        self.now = now or timezone.now()
        self._held: dict[int, list] | None = None
        self._shared: dict[int, list] | None = None

    @property
    def uses_epo(self) -> bool:
        return self.product == EPO

    @property
    def name(self) -> str:
        return NAME[self.product]

    def _rows(self, asset_id) -> list:
        from .models import Endpoint

        if self._held is None:
            self._held = {}
            for row in Endpoint.objects.filter(system_id=self.system_id, gone=False, asset__isnull=False).select_related("server"):
                self._held.setdefault(row.asset_id, []).append(row)
        return self._held.get(asset_id) or self._above(asset_id)

    def _above(self, asset_id) -> list:
        """ePO's systems for the same machine in the programs above this one. A machine several programs list (a
        domain's servers are in every enclave's package) is tied to the asset of the program above them (epo/sync.py),
        and the enclaves read it there: the same name, and the same address where both give one (readiness/hosts.py)."""
        from core.models import Asset, System

        from .models import Endpoint

        if self._shared is None:
            self._shared = {}
            system = System.objects.filter(pk=self.system_id).first()
            chain, seen, current = [], {self.system_id}, system.parent_ato if system is not None else None
            while current is not None and current.pk not in seen:
                chain.append(current)
                seen.add(current.pk)
                current = current.parent_ato
            mine = {asset.hostname: asset for asset in Asset.objects.filter(system_id=self.system_id).only("hostname", "ip_address")} if chain else {}
            for ancestor in chain:                                    # nearest first: the nearest program that holds it wins
                twins = {twin.pk: mine[twin.hostname].pk for twin in Asset.objects.filter(system=ancestor, hostname__in=list(mine)).only("hostname", "ip_address")
                         if not (twin.ip_address and mine[twin.hostname].ip_address) or twin.ip_address == mine[twin.hostname].ip_address}
                found: dict[int, list] = {}
                for row in Endpoint.objects.filter(asset_id__in=list(twins), gone=False).select_related("server"):
                    found.setdefault(twins[row.asset_id], []).append(row)
                for own, rows in found.items():
                    self._shared.setdefault(own, rows)
        return self._shared.get(asset_id, [])

    def endpoint(self, asset_id):
        """The system ePO holds for an asset of the program (its own, or the one of the program above that lists the
        same machine), None when it holds none."""
        if not asset_id:
            return None
        return _best(self._rows(asset_id), self.now)

    def read(self, record, own):
        """The firewall answer of a scanned host (a HostFacts). `own` is what the scan read of the operating system's
        firewall, and is returned untouched while that is the program's host firewall."""
        if not self.uses_epo:
            return own
        return self._answer(self.endpoint(record.asset_id), own)

    def unscanned(self, asset):
        """The firewall answer of a host no scan has read, from ePO alone: None while the operating system's firewall is
        the program's host firewall, and where ePO lists no firewall module on the host (there is nothing to say)."""
        if not self.uses_epo or asset is None:
            return None
        return self._answer(self.endpoint(asset.pk), None)

    def _answer(self, endpoint, own):
        from collect.security import BAD, GOOD, WARN, Answer

        found = module_of(endpoint) if endpoint is not None else None
        if found is None:
            if own is None:
                return None
            why = "ePO holds no system for this host" if endpoint is None else "ePO lists no Endpoint Security Firewall on this system"
            if own.state == GOOD:
                return Answer("firewall", GOOD, own.value, f"{why}. The operating system's firewall was read instead: it is on.", own.short)
            if own.state == BAD:
                return Answer("firewall", BAD, own.value, f"{why}. {own.detail or 'The operating system’s firewall is off.'} "
                              "To fix: deploy the firewall module to it from ePO, or switch the operating system's firewall on.", own.short)
            return Answer("firewall", own.state, own.value, f"{why}, and the scan did not read the operating system's firewall. To fix: scan the host again.", own.short)
        name, version = found
        listed = f"ePO lists {name}{' ' + version if version else ''} on this system"
        if reporting(endpoint, self.now):
            return Answer("firewall", GOOD, f"Trellix ENS Firewall{' ' + version if version else ''} (ePO)",
                          f"{listed}, and its agent last reported on {_day(endpoint.last_update)}. {PRESENCE}", "ENS (ePO)", source="epo")
        limit = endpoint.server.stale_days or 30
        age = endpoint.age_days(self.now)
        if endpoint.managed is False:
            silent = "ePO does not manage the system (no agent reports from it)"
        elif age is None:
            silent = "ePO holds no time of its agent's last report"
        else:
            silent = f"its agent last reported {age} day{'s' if age != 1 else ''} ago (ePO counts an agent as not communicating after {limit})"
        if own is not None and own.state == GOOD:
            return Answer("firewall", GOOD, own.value, f"{listed}, but {silent}. The operating system's firewall was read instead: it is on.", own.short)
        if own is None:
            theirs = "No host scan has read the operating system's firewall."
        elif own.state == BAD:
            theirs = own.detail or "The operating system's firewall is off."
        else:
            theirs = "The scan did not read the operating system's firewall."
        return Answer("firewall", WARN, "Not verified", f"{listed}, but {silent}. {theirs} "
                      "To fix: bring its agent back into contact with ePO, then read ePO again.", source="epo")


class Readers:
    """A reader for each program, made when it is first asked for: for a page that goes through the hosts of more than
    one program (a machine shown under a program through the one above it keeps the host firewall of its own)."""

    def __init__(self, now=None):
        self.now = now or timezone.now()
        self._by: dict = {}

    def of(self, system_id) -> Reader:
        if system_id not in self._by:
            self._by[system_id] = Reader(system_id, now=self.now)
        return self._by[system_id]


# --------------------------------------------------------------------------- #
# For the pages
# --------------------------------------------------------------------------- #
def standing(system, now=None) -> dict:
    """What the Trellix ePO page says of a program's host firewall: the choice, who made it, and how many of the
    systems ePO holds for the program list the firewall module and report."""
    from .models import Endpoint

    now = now or timezone.now()
    on_file = stored(system.pk)
    chosen = EPO if on_file.get("product") == EPO else OS
    held: dict[int, list] = {}
    for row in Endpoint.objects.filter(system=system, gone=False, asset__isnull=False).select_related("server"):
        held.setdefault(row.asset_id, []).append(row)
    best = [_best(rows, now) for rows in held.values()]
    listed = [row for row in best if module_of(row) is not None]
    at = None
    if on_file.get("at"):
        try:
            at = datetime.fromisoformat(str(on_file["at"]))
        except ValueError:
            at = None
    return {"product": chosen, "name": NAME[chosen], "uses_epo": chosen == EPO, "by": on_file.get("by", ""), "at": at,
            "choices": [{"value": value, "label": label, "about": about, "current": value == chosen} for value, label, about in CHOICES],
            "held": len(best), "listed": len(listed), "reporting": sum(1 for row in listed if reporting(row, now)), "presence": PRESENCE}


def lists_no_module(endpoint) -> bool:
    """A system ePO manages that lists no firewall module (what the page's "No firewall module" view shows)."""
    return module_of(endpoint) is None
