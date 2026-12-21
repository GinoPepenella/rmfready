"""The checklist of one ATO as the pages show it, and what changes it: an answer, an assessment, a sign-off.

`rows(system, kind)` puts, for every item of a checklist: what is asked, where its answer comes from (mapping.py), what
the data on file says (evaluators.py), what was answered, what the assessor made of it, and the items of the other
checklists that ask the same thing. Everything a page or an export needs of an item is on its row.

(5.7) The checklist is the items the data answers, in whole or in part; the items nothing on file can answer are listed
only where an administrator shows them (options.py). Where the data answers an item plainly, its answer is applied
without anybody asking (`sync`): it is the data's answer, says so, and follows the data until a person answers the item.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from django.db import transaction
from django.utils import timezone

from core.audit import audit
from core.models import DataVersion, Setting
from core.permissions import can

from . import evaluators, mapping, options, stigties
from .models import Item, Response, Signoff

# The filters of the page: key -> (label, what it shows).
SHOWS = [
    ("all", "All"), ("todo", "Not answered"), ("data_no", "Data says no"),
    ("differs", "Differs from data"), ("short", "Below 100%"), ("no", "Answered No"), ("validate", "System health"),
    ("unassessed", "Awaiting SCA"), ("manual", "Manual"),
]
# (5.7) The filters the page offers as buttons: three. The others are understood in an address (a tile above the list,
# System health and the To do page lead to them), and the one in use is then named beside these, to be left.
SHOWN = ("all", "todo", "data_no")
# (5.8) The checklists as they are shown: the ISSM / ISSO list and the IT self-inspection are one.
CHECKLISTS = [(mapping.ONE, "ISSO and IT inspection checklist"), ("cpso", Item.Kind.CPSO.label)]
VALIDATION = "validation"       # the pseudo-checklist a validator signs off: every item marked `validate`


def shows() -> list[tuple[str, str]]:
    """The filters as the switches stand: no SCA filter without SCA review, no manual one while manual items are not listed."""
    off = ({"unassessed"} if not options.sca_review() else set()) | ({"manual"} if not options.show_manual() else set())
    return [(key, label) for key, label in SHOWS if key not in off]


def listed(kind: str, number: str, manual: bool | None = None) -> bool:
    """Whether an item is on the checklist: the data answers it, in whole or in part, or manual items are shown."""
    return (options.show_manual() if manual is None else manual) or mapping.of(kind, number).mode != mapping.MANUAL


def _of_kind(items, kind: str | None):
    """The items of one checklist as it is shown: mapping.ONE is the ISSM / ISSO list and the IT self-inspection together."""
    if not kind:
        return items
    return items.filter(kind__in=mapping.ONE_OF) if kind == mapping.ONE else items.filter(kind=kind)


def _twin(kind: str, number: str) -> tuple[str, str] | None:
    """The ISSM / ISSO item an item of the IT list is asked as, where both ask the same question."""
    if kind != "it" or not mapping.carries(kind, number):
        return None
    return next((key for key in mapping.aligned(kind, number) if key[0] == "issm"), None)


def listed_ids(kind: str | None = None, manual: bool | None = None) -> list[int]:
    """The items on the checklist (of one list, or of all), for what is found and linked to."""
    manual = options.show_manual() if manual is None else manual
    items = _of_kind(Item.objects.filter(retired=False), kind)
    return [pk for pk, key, number in items.values_list("pk", "kind", "number") if listed(key, number, manual)]


def counted_ids(kind: str | None = None, manual: bool | None = None) -> list[int]:
    """The same for what is counted: a question both lists ask is one question (and its answer is on both items)."""
    manual = options.show_manual() if manual is None else manual
    items = _of_kind(Item.objects.filter(retired=False), kind)
    found = {(key, number): pk for pk, key, number in items.values_list("pk", "kind", "number") if listed(key, number, manual)}
    return [pk for key, pk in found.items() if _twin(*key) not in found]


def standing(responses):
    """Of the answers to a question both lists ask (its own item's first), the one that stands. One answer is kept on both
    items since 5.8; before, each list was answered by itself. A person's answer stands before the data's, and of two people's a
    No before another: what somebody found wrong is not hidden behind what the other list says."""
    answered = [response for response in responses if response is not None and response.answer]
    if answered:
        return min(answered, key=lambda response: (response.from_data, response.answer != "no"))
    return next((response for response in responses if response is not None), None)


EVIDENCE_LENGTH = 500


def together(pairs) -> tuple[str, str]:
    """(note, evidence) of a question both lists ask: what was written to either item, each text once and the second under the
    name of its item. `pairs`: (item, response), the one that stands first."""
    notes, places = [], []
    for item, response in pairs:
        if response is None:
            continue
        for text, kept in ((response.note.strip(), notes), (response.evidence.strip(), places)):
            if text and all(text != other for _ref, other in kept):
                kept.append((item.ref, text))
    lines = [text if n == 0 else f"{ref}: {text}" for n, (ref, text) in enumerate(notes)]
    evidence = "; ".join(text for _ref, text in places)
    if len(evidence) > EVIDENCE_LENGTH:         # (both in full: the second goes to the note)
        lines += [f"{ref}: evidence: {text}" for ref, text in places[1:]]
        evidence = places[0][1]
    return "\n".join(lines), evidence


def answers(systems, kind: str | None = None) -> dict[tuple[int, int], Response]:
    """{(ATO, item): the answer that stands} for the questions of a checklist as they are counted (counted_ids)."""
    items = {(item.kind, item.number): item.pk for item in _of_kind(Item.objects.filter(retired=False), kind)}
    ids = counted_ids(kind)
    key_of = {pk: key for key, pk in items.items()}
    asked = {pk: [pk] + [items[other] for other in mapping.aligned(*key_of[pk]) if other in items and _twin(*other) == key_of[pk]] for pk in ids}
    held = {(r.system_id, r.item_id): r for r in Response.objects.filter(system__in=systems, item__in={pk for group in asked.values() for pk in group})}
    out = {}
    for system in {system for system, _item in held}:
        for pk, group in asked.items():
            response = standing([held.get((system, one)) for one in group])
            if response is not None and response.answer:
                out[(system, pk)] = response
    return out


@dataclass
class Row:
    item: Item
    map: mapping.Map
    result: evaluators.Result | None
    response: Response | None
    aligned: list = field(default_factory=list)       # [{"item", "response", "same"}]
    verify: str = ""                              # how it is verified by hand, where there is a usual way (mapping.VERIFY)
    # What the STIGs on file say of each control the item cites (readiness/stigties.py), and whether those results
    # count toward the item (mapping.py names the controls whose rules ask the item's own question).
    ties: list = field(default_factory=list)
    stig_counts: bool = False
    # (5.8) the items of the other list that ask the same question, asked here (merged), and where the row stands
    twins: list = field(default_factory=list)
    place: Item | None = None
    own: Response | None = None                   # what was answered to its own item, where a twin's answer stands (merged)

    @property
    def label(self) -> str:
        """Its number on the checklist: 48 on the ISSM / ISSO list, IT 7 on the IT self-inspection."""
        return self.item.number if self.item.kind != "it" else f"IT {self.item.number}"

    @property
    def section(self) -> str:
        return (self.place or self.item).section

    @property
    def subsection(self) -> str:
        return (self.place or self.item).subsection

    @property
    def disagreeing(self) -> list:
        """The items of the row a person answered otherwise (before the two lists were one): the next answer settles them."""
        return [{"ref": item.ref, "response": response} for item, response in self.held
                if response is not None and response.answer and not response.from_data and response.answer != self.answer]

    @property
    def held(self) -> list[tuple[Item, Response | None]]:
        """Every item of the row with what was answered to it, the answer that stands first."""
        every = [(self.item, self.own or self.response), *((twin.item, twin.response) for twin in self.twins)] if self.twins else [(self.item, self.response)]
        return sorted(every, key=lambda pair: pair[1] is not self.response)

    @property
    def note(self) -> str:
        return together(self.held)[0]

    @property
    def evidence(self) -> str:
        return together(self.held)[1]

    def says(self, needle: str) -> bool:
        """Whether a word, a number or a control is in the item, or in one that is asked with it."""
        return any(needle in row.item.text.lower() or needle in row.item.reference.lower() or needle in (row.item.number.lower(), row.label.lower())
                   or needle in row.item.detail.lower() or any(needle == control.lower() for control in row.item.controls) for row in (self, *self.twins))

    @property
    def answer(self) -> str:
        return self.response.answer if self.response else ""

    @property
    def answered(self) -> bool:
        return bool(self.answer)

    @property
    def mode_label(self) -> str:
        return mapping.MODE_LABEL[self.map.mode]

    @property
    def suggests(self) -> str:
        """The answer the data offers ('' where it does not speak plainly, or the item is not an automated one)."""
        return self.result.suggests if self.result is not None and self.map.mode == mapping.AUTO else ""

    @property
    def differs(self) -> bool:
        """The answer of record says one thing and the data on file another."""
        return bool(self.result is not None and self.result.suggests and self.answer in ("yes", "no") and self.result.suggests != self.answer)

    @property
    def determination(self) -> str:
        return self.response.determination if self.response else ""

    @property
    def topic_label(self) -> str:
        return mapping.TOPIC_LABEL.get(self.map.topic, "")

    @property
    def answer_tone(self) -> str:
        return {"yes": "good", "no": "critical", "na": "muted"}.get(self.answer, "")

    def matches(self, show: str) -> bool:
        if show == "todo":
            return not self.answered
        if show == "no":
            return self.answer == "no"
        if show == "data_no":
            return self.result is not None and self.result.state == evaluators.NO
        if show == "short":
            return self.result is not None and self.result.measured and self.result.percent < 100
        if show == "differs":
            return self.differs
        if show == "manual":
            return self.map.mode == mapping.MANUAL
        if show == "validate":
            return self.map.validate
        if show == "unassessed":
            return self.answered and not self.determination
        return True


def rows(system, kind: str | None = None, *, only_validation: bool = False, demand=(), manual: bool | None = None) -> list[Row]:
    """The items of a checklist (or of all of them) with what the data says of each and what was answered. `demand`
    names the costly evaluators to work out now (evaluators.ON_DEMAND): without it an item that rests on one says that
    it has not been worked out. `manual` lists the items nothing on file answers too (by default: as options.py says)."""
    manual = options.show_manual() if manual is None else manual
    items = _of_kind(Item.objects.filter(retired=False), kind)
    items = [item for item in items.order_by("kind", "order") if listed(item.kind, item.number, manual)]
    if only_validation:
        items = [item for item in items if mapping.of(item.kind, item.number).validate]
    responses = {r.item_id: r for r in Response.objects.filter(system=system).select_related("carried_from")}
    by_key = {(item.kind, item.number): item for item in Item.objects.filter(retired=False)}
    wanted = {check for item in items for check in mapping.of(item.kind, item.number).checks}
    results = evaluators.evaluate(system, wanted, demand=demand) if wanted else {}
    tied = stigties.cited(system) if any(item.controls for item in items) else {}
    out = []
    for item in items:
        found = mapping.of(item.kind, item.number)
        row = Row(item=item, map=found, result=evaluators.combine([results[check] for check in found.checks if check in results]), response=responses.get(item.pk),
                  verify=mapping.VERIFY.get(found.verify, ""), ties=stigties.for_item(system, item, tied),
                  stig_counts=any(check.startswith(("cci:", "stig:")) for check in found.checks))
        for key in mapping.aligned(item.kind, item.number):
            other = by_key.get(key)
            if other is not None and listed(other.kind, other.number, manual):
                row.aligned.append({"item": other, "response": responses.get(other.pk), "same": mapping.carries(item.kind, item.number)})
        out.append(row)
    return merged(out, by_key) if kind == mapping.ONE or only_validation else out


def merged(found: list[Row], by_key: dict) -> list[Row]:
    """(5.8) The ISSM / ISSO list and the IT self-inspection as one: a question both ask is one row, which carries both
    numbers and both wordings; an item only the IT list has stands after the item it belongs with. Every row given is in
    what comes back, as a row or as the twin of one."""
    rows_by = {(row.item.kind, row.item.number): row for row in found}
    out: list[tuple[tuple, Row]] = []
    for row in found:
        key = (row.item.kind, row.item.number)
        if row.item.kind != "it":
            out.append((((0 if row.item.kind == "issm" else 2), row.item.order, 0, 0), row))
            continue
        lead = rows_by.get(_twin(*key)) if _twin(*key) else None
        if lead is not None:
            lead.twins.append(row)
            lead.own = lead.own or lead.response
            lead.response = standing([lead.response, row.response])
            continue
        row.place = by_key.get(("issm", mapping.AFTER.get(row.item.number, "")))
        out.append(((0, row.place.order, 1, row.item.order) if row.place is not None else (1, row.item.order, 0, 0), row))
    for _where, row in out:
        taken = {twin.item.pk for twin in row.twins}
        row.aligned = [other for other in row.aligned if other["item"].pk not in taken]
    return [row for _where, row in sorted(out, key=lambda pair: pair[0])]


def stats(found: list[Row]) -> dict:
    total = len(found)
    answered = [row for row in found if row.answered]
    out = {
        "total": total, "answered": len(answered), "todo": total - len(answered),
        "yes": sum(1 for row in found if row.answer == "yes"), "no": sum(1 for row in found if row.answer == "no"), "na": sum(1 for row in found if row.answer == "na"),
        "data_no": sum(1 for row in found if row.result is not None and row.result.state == evaluators.NO),
        "data_yes": sum(1 for row in found if row.result is not None and row.result.state == evaluators.YES),
        "differs": sum(1 for row in found if row.differs),
        "auto": sum(1 for row in found if row.map.mode == mapping.AUTO), "assisted": sum(1 for row in found if row.map.mode == mapping.ASSISTED),
        "manual": sum(1 for row in found if row.map.mode == mapping.MANUAL), "mr": sum(1 for row in found if row.item.mr),
        "shared": sum(1 for row in found if row.aligned), "validate": sum(1 for row in found if row.map.validate),
        "concur": sum(1 for row in found if row.determination == "concur"), "nonconcur": sum(1 for row in found if row.determination == "nonconcur"),
        "unassessed": sum(1 for row in answered if not row.determination),
        "from_data": sum(1 for row in answered if row.response.from_data),
    }
    out["percent"] = round(100 * out["answered"] / total) if total else 0
    out["assessed"] = out["concur"] + out["nonconcur"]
    # What was counted: the items whose result is a share (29 of 30 systems), and what they come to together. The mean
    # of their percentages, with the rating it earns on the tailored scale: one figure for "how far does the data on
    # file bear this checklist out".
    shares = [row.result.percent for row in found if row.result is not None and row.result.measured]
    out["measured"], out["short"] = len(shares), sum(1 for share in shares if share < 100)
    out["score"] = round(sum(shares) / len(shares)) if shares else None
    if out["short"] and out["score"] == 100:
        out["score"] = 99                   # like an item's own share: only all of them is 100
    out["rating"] = evaluators.rating_of(out["score"]) if shares else ""
    out["rating_tone"] = evaluators.RATING_TONE.get(out["rating"], "muted")
    out["stig"] = sum(1 for row in found if row.ties)
    return out


def sections(found: list[Row]) -> list[dict]:
    """The rows under their section and sub-section headings, in the workbook's order."""
    out: list[dict] = []
    for row in found:
        title = row.section or "Items"
        if not out or out[-1]["title"] != title:
            out.append({"title": title, "groups": [], "rows": []})
        section = out[-1]
        if not section["groups"] or section["groups"][-1]["title"] != row.subsection:
            section["groups"].append({"title": row.subsection, "rows": []})
        section["groups"][-1]["rows"].append(row)
        section["rows"].append(row)
    for section in out:
        section["answered"] = sum(1 for row in section["rows"] if row.answered)
        section["total"] = len(section["rows"])
    return out


def may_answer(user, item: Item) -> bool:
    if can(user, "answer"):
        return True
    # (an answer is the answer to the item asked with it too: who may answer one of the two answers both)
    asked = [(item.kind, item.number)] + (mapping.aligned(item.kind, item.number) if mapping.carries(item.kind, item.number) else [])
    return can(user, "answer_validation") and any(mapping.of(*key).validate for key in asked)


def _snapshot(response: Response, result) -> None:
    if result is None:
        response.auto_state, response.auto_summary, response.auto_at = "", "", None
    else:
        response.auto_state, response.auto_summary, response.auto_at = result.state, result.summary[:500], timezone.now()


@transaction.atomic
def answer(request, system, item: Item, value: str, note: str | None = None, evidence: str | None = None, *, result=None, carried_from: Item | None = None,
           from_data: bool = False) -> Response:
    """Record the answer to an item (and, where another checklist asks the same thing, there too).

    `from_data`: the data's own answer, applied by `sync`. It names nobody, is carried nowhere (an item of another
    checklist has its own data, or needs a person), and is neither audited nor counted as a change one by one: `sync`
    does both once for all it applied."""
    if value not in ("", "yes", "no", "na"):
        raise ValueError("An answer is Yes, No or N/A.")
    user = getattr(request, "user", None)
    name = user.get_username() if user is not None and getattr(user, "is_authenticated", False) else ""
    response, _ = Response.objects.select_for_update().get_or_create(system=system, item=item)
    if (note is None or evidence is None) and carried_from is None and not from_data and mapping.carries(item.kind, item.number):
        # the answer becomes the answer of both items: what was written to either is kept
        both = together([(item, response), *((other.item, other) for other in _asked_with(system, item))])
        note, evidence = both[0] if note is None else note, both[1] if evidence is None else evidence
    changed = response.answer != value
    response.answer = value
    if note is not None:
        response.note = note.strip()
    if evidence is not None:
        response.evidence = evidence.strip()[:EVIDENCE_LENGTH]
    response.answered_by, response.answered_at = (name if not from_data else "", timezone.now()) if value else ("", None)
    response.carried_from = carried_from
    response.from_data = bool(from_data and value)
    response.stale = False
    if result is None and carried_from is None:
        found = mapping.of(item.kind, item.number)
        # (one item is being answered: what the data says of it is worked out in full, whatever it costs)
        result = evaluators.combine(list(evaluators.evaluate(system, found.checks, demand=found.checks).values())) if found.checks else None
    _snapshot(response, result)
    if changed and response.determination:
        # the assessor concurred with another answer than this one
        response.determination, response.assessor_note, response.assessed_by, response.assessed_at = "", "", "", None
    response.save()
    if carried_from is None and not from_data:
        audit(request, "readiness.answered", f"{system.acronym} {item.ref}", answer=value or "cleared", data=response.auto_state)
        if mapping.carries(item.kind, item.number):
            for kind, number in mapping.aligned(item.kind, item.number):
                other = Item.objects.filter(kind=kind, number=number, retired=False).first()
                if other is None:
                    continue
                # (5.8) the two are one question on one checklist: one answer is the answer to both
                answer(request, system, other, value, note if note is not None else response.note, evidence if evidence is not None else response.evidence,
                       result=result, carried_from=item)
        DataVersion.bump()
    return response


def _asked_with(system, item: Item) -> list[Response]:
    """What was answered to the items that ask the same question as this one."""
    if not mapping.carries(item.kind, item.number):
        return []
    others = [Item.objects.filter(kind=kind, number=number, retired=False).first() for kind, number in mapping.aligned(item.kind, item.number)]
    return list(Response.objects.filter(system=system, item__in=[other.pk for other in others if other]).select_related("item"))


def assess(request, system, item: Item, determination: str, note: str = "") -> Response:
    if determination not in ("", "concur", "nonconcur"):
        raise ValueError("An assessment is Concur or Do not concur.")
    held = [Response.objects.filter(system=system, item=item).first(), *_asked_with(system, item)]
    response = standing(held)                           # (5.8) asked once on the checklist, and assessed once: the answer the row shows
    if response is None or not response.answer:
        raise ValueError("There is no answer to assess yet.")
    if determination == "nonconcur" and not note.strip():
        raise ValueError("Say why you do not concur.")
    response.determination = determination
    response.assessor_note = note.strip()
    response.assessed_by, response.assessed_at = (request.user.get_username(), timezone.now()) if determination else ("", None)
    response.save()
    Response.objects.filter(pk__in=[other.pk for other in held if other is not None and other is not response and other.answer == response.answer]).update(
        determination=response.determination, assessor_note=response.assessor_note, assessed_by=response.assessed_by, assessed_at=response.assessed_at)
    audit(request, "readiness.assessed", f"{system.acronym} {item.ref}", determination=determination or "cleared")
    DataVersion.bump()
    return response


def _synced_key(system) -> str:
    return f"readiness_synced:{system.pk}"


def sync(system, request=None) -> int:
    """(5.7) Apply the data's answers: every automated item the data answers plainly takes that answer, without anybody
    asking. Returns how many answers it gave, changed or withdrew.

    An answer applied from the data is the data's (Response.from_data): it follows the data, to its other answer when
    the data changes, and back to Not answered when the data no longer answers plainly. A person's answer is never
    touched: where the data then says otherwise, the item says so (Row.differs). Run when a page that shows the answers
    is opened, and once for a state of the data (its version, and the day: some readings age by the day). Applying an
    answer after a sign-off changes nothing of the sign-off, which is kept as it stood; the sign-off says how many
    answers changed since, and the audit log names them."""
    stamp = f"{DataVersion.current()}:{timezone.localdate().isoformat()}"
    if Setting.get(_synced_key(system)) == stamp:
        return 0
    applied, withdrawn = [], []
    for row in rows(system, manual=False):
        if row.map.mode != mapping.AUTO or row.result is None or row.result.deferred:
            continue                    # (an evaluator that is worked out only when asked for has said nothing yet)
        current = row.response
        if current is not None and current.answer and not current.from_data:
            continue                    # a person's answer, or one carried from a person's answer: it stands
        offered = row.suggests
        if offered and (current is None or current.answer != offered):
            answer(request, system, row.item, offered, result=row.result, from_data=True)
            applied.append(f"{row.item.ref} {offered}")
        elif not offered and current is not None and current.answer:
            answer(request, system, row.item, "", result=row.result, from_data=True)
            withdrawn.append(row.item.ref)
    if applied or withdrawn:
        # (the data answered, not whoever opened the page: the entry names nobody)
        audit(None, "readiness.answered_from_data", system.acronym, applied=applied[:60], withdrawn=withdrawn[:60])
        DataVersion.bump()
        stamp = f"{DataVersion.current()}:{timezone.localdate().isoformat()}"
    Setting.put(_synced_key(system), stamp)
    return len(applied) + len(withdrawn)


def _newest_signoff(system, kind: str, role: str) -> Signoff | None:
    """The sign-off that stands. Before 5.8 the ISSM / ISSO list and the IT self-inspection were signed one by one: both
    signed is the one checklist signed, as of the earlier of the two."""
    latest = Signoff.objects.filter(system=system, kind=kind, role=role).first()
    if latest is not None or kind != mapping.ONE:
        return latest
    each = [Signoff.objects.filter(system=system, kind=part, role=role).first() for part in mapping.ONE_OF]
    return min(each, key=lambda signoff: signoff.at) if all(each) else None


def signoffs(system, kind: str, found: list[Row] | None = None) -> list[dict]:
    """The newest sign-off of each role on a checklist, and whether anything changed after it."""
    found = found if found is not None else rows(system, None if kind == VALIDATION else kind, only_validation=kind == VALIDATION)
    out = []
    for role, label in Signoff.Role.choices:
        latest = _newest_signoff(system, kind, role)
        if latest is None:
            out.append({"role": role, "label": label, "signoff": None, "changed": 0})
            continue
        stamp = "assessed_at" if role == Signoff.Role.SCA else "answered_at"
        changed = sum(1 for row in found if row.response is not None and getattr(row.response, stamp) is not None and getattr(row.response, stamp) > latest.at)
        out.append({"role": role, "label": label, "signoff": latest, "changed": changed})
    return out


def sign(request, system, kind: str, role: str, note: str = "") -> Signoff:
    found = rows(system, None if kind == VALIDATION else kind, only_validation=kind == VALIDATION)
    summary = stats(found)
    if role == Signoff.Role.SCA and summary["unassessed"] and options.sca_review():
        raise ValueError(f"{summary['unassessed']} answered item{'s are' if summary['unassessed'] != 1 else ' is'} not assessed yet.")
    if role != Signoff.Role.SCA and summary["todo"]:
        raise ValueError(f"{summary['todo']} item{'s are' if summary['todo'] != 1 else ' is'} not answered yet.")
    made = Signoff.objects.create(system=system, kind=kind, role=role, by=request.user.get_username(), name=getattr(request.user, "label", ""), note=note.strip(),
                                  summary={**{key: summary[key] for key in ("total", "answered", "yes", "no", "na", "concur", "nonconcur", "data_no", "differs", "from_data")},
                                           # (5.7) what the checklist was when it was signed: the items listed, and whether the SCA reviewed each answer
                                           "manual_listed": options.show_manual(), "sca_review": options.sca_review()})
    audit(request, "readiness.signed", f"{system.acronym} {kind}", role=role, yes=summary["yes"], no=summary["no"], na=summary["na"])
    return made


def progress(system) -> dict:
    """The few figures of the checklists of an ATO that other pages quote (the dashboard, the program page)."""
    out = {}
    for kind, label in CHECKLISTS:
        total = len(counted_ids(kind))
        given = answers([system.pk], kind).values()
        out[kind] = {"label": label, "total": total, "answered": len(given), "no": sum(1 for response in given if response.answer == "no"),
                     "percent": round(100 * len(given) / total) if total else 0}
    return out
