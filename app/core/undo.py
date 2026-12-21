"""The undo history.

Every change a person makes (an upload, applying a capability, editing an ATO) is recorded as an `Action`. Before the change runs, the rows it may touch are written
to a compressed before-image under `UNDO_DIR`. Undo puts those rows back exactly as they were;
because the state just before the undo is saved the same way, an undo can itself be redone.

What "the rows it may touch" means is declared once, here: each kind of data is a *group* of
tables scoped to one ATO (or a global group such as the capability catalog), listed parents first. An
action names the groups it changes; nothing else needs to know how to reverse it.

Two actions *overlap* when they touch the same table of the same ATO. An action can be undone
only while no later, still-applied action overlaps it, so history is unwound newest first where it
matters and independently where it does not (undoing an upload to one ATO never requires undoing
work on another).
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime, time
from decimal import Decimal
from pathlib import Path

from django.apps import apps
from django.conf import settings
from django.db import models, transaction
from django.utils import timezone

from .models import Action, DataVersion

log = logging.getLogger(__name__)

CHUNK = 2000
EXISTS = "core.System!"  # marker: the action creates or deletes the ATO itself


class UndoError(Exception):
    """An undo or redo that cannot be carried out, with a reason a person can act on."""


@dataclass(frozen=True)
class Spec:
    key: str
    label: str  # app_label.Model
    scope: str | None = None  # field path holding the ATO's id; None for a global table
    where: tuple = ()  # ((lookup, value), ...) restricting a global table
    sync: bool = False  # rows are referenced from outside their group: update in place instead of replacing
    row: str = ""  # one row per ATO in a table that has no column for the ATO (core.Setting): its key, with {} for the ATO's id

    @property
    def model(self):
        return apps.get_model(self.label)

    @property
    def per_ato(self) -> bool:
        """Whether the rows it saves are those of one ATO (an entry that names it then carries that ATO's id)."""
        return self.scope is not None or bool(self.row)

    def rows(self, system_id: int | None):
        qs = self.model._base_manager.all()
        if self.row:
            return qs.filter(pk=self.row.format(system_id))
        if self.scope is not None:
            return qs.filter(**{self.scope: system_id})
        return qs.filter(**dict(self.where))


# Parents before children: restores insert in this order and delete in the reverse.
SPECS: list[Spec] = [
    Spec("core.System", "core.System", scope="pk", sync=True),
    Spec("core.Asset", "core.Asset", scope="system_id", sync=True),
    Spec("stigs.Checklist", "stigs.Checklist", scope="system_id"),
    Spec("stigs.Finding", "stigs.Finding", scope="system_id"),
    Spec("stigs.ChecklistRun", "stigs.ChecklistRun", scope="system_id"),        # 5.8: what earlier checklists said
    Spec("vulns.Scan", "vulns.Scan", scope="system_id"),
    Spec("vulns.ScanHost", "vulns.ScanHost", scope="scan__system_id"),
    Spec("vulns.VulnFinding", "vulns.VulnFinding", scope="system_id"),
    Spec("containers.NessusSighting", "containers.NessusSighting", scope="system_id"),
    Spec("poam.PoamItem", "poam.PoamItem", scope="system_id"),
    Spec("software.SoftwareReport", "software.SoftwareReport", scope="system_id"),
    Spec("software.SoftwareTitle", "software.SoftwareTitle", scope="system_id"),
    Spec("software.SoftwareFlag", "software.SoftwareFlag", scope="system_id"),
    Spec("software.SoftwareChange", "software.SoftwareChange", scope="system_id"),
    Spec("controls.AppliedCapability", "controls.AppliedCapability", scope="system_id"),
    Spec("controls.ControlState", "controls.ControlState", scope="system_id"),
    Spec("risk.RiskAcceptance", "risk.RiskAcceptance", scope="system_id"),
    Spec("risk.Whitelist", "risk.Whitelist", scope="system_id"),
    Spec("risk.PoolItem", "risk.PoolItem", scope="system_id"),
    Spec("posture.RemediationItem", "posture.RemediationItem", scope="system_id"),
    Spec("software.SoftwareWhitelist", "software.SoftwareWhitelist", scope="system_id"),
    Spec("stigs.ExcludedBenchmark", "stigs.ExcludedBenchmark", scope="system_id"),
    Spec("posture.Snapshot", "posture.Snapshot", scope="system_id"),
    # 4.0: what an ATO answered to the inspection checklist, who signed it off, and its subnets
    Spec("readiness.Response", "readiness.Response", scope="system_id"),
    Spec("readiness.Signoff", "readiness.Signoff", scope="system_id"),
    Spec("validation.Subnet", "validation.Subnet", scope="system_id"),
    # 5.0: what an assessor made of each control, the deployments of an ATO and the evidence repository. These are in no
    # group an import or an edit names: they are saved and put back only with the ATO itself (the group "everything",
    # which deleting an ATO takes), so that undoing the deletion brings the ATO back whole. An approval, a disposition
    # and a line of a deployment's history are therefore never rewound by undoing something else.
    Spec("controls.ControlAssessment", "controls.ControlAssessment", scope="system_id"),
    Spec("deployment.Deployment", "deployment.Deployment", scope="system_id"),
    Spec("deployment.Approval", "deployment.Approval", scope="deployment__system_id"),
    Spec("deployment.Member", "deployment.Member", scope="deployment__system_id"),
    Spec("deployment.Requirement", "deployment.Requirement", scope="deployment__system_id"),
    Spec("deployment.Disposition", "deployment.Disposition", scope="requirement__deployment__system_id"),
    Spec("artifacts.Artifact", "artifacts.Artifact", scope="system_id"),
    Spec("artifacts.Subject", "artifacts.Subject", scope="artifact__system_id"),
    Spec("deployment.RequirementEvidence", "deployment.RequirementEvidence", scope="requirement__deployment__system_id"),
    Spec("deployment.ConfigResult", "deployment.ConfigResult", scope="requirement__deployment__system_id"),
    Spec("deployment.Event", "deployment.Event", scope="deployment__system_id"),
    # (up to 5.5 the scoring could be tailored, and saving it was an action; the spec is kept so that a history written
    # then can still be read and unwound. Nothing reads the row it restores.)
    Spec("setting.tailoring", "core.Setting", where=(("pk", "tailoring"),), sync=True),
    # 5.6: which product is the host firewall of an ATO (epo/firewall.py): one row of core.Setting under the ATO's own key
    Spec("setting.host_firewall", "core.Setting", row="host_firewall:{}", sync=True),
    # 5.7: the OUs of the directory that hold an ATO's accounts (directory/services.py): one row of core.Setting under the ATO's own key
    Spec("setting.directory_scope", "core.Setting", row="directory_scope:{}", sync=True),
    Spec("catalog.capability", "controls.Capability", where=(("builtin", False),), sync=True),
    Spec("catalog.component", "controls.CapabilityComponent", where=(("capability__builtin", False),)),
    Spec("catalog.mapping", "controls.CapabilityMapping", where=(("component__capability__builtin", False),)),
]
SPEC = {spec.key: spec for spec in SPECS}
ORDER = {spec.key: index for index, spec in enumerate(SPECS)}

GROUPS: dict[str, list[str]] = {
    "stig": ["core.Asset", "stigs.Checklist", "stigs.Finding", "stigs.ChecklistRun"],
    "vuln": ["core.Asset", "vulns.Scan", "vulns.ScanHost", "vulns.VulnFinding", "containers.NessusSighting"],
    "poam": ["poam.PoamItem"],
    "software": ["software.SoftwareReport", "software.SoftwareTitle", "software.SoftwareFlag", "software.SoftwareChange"],
    "capabilities": ["controls.AppliedCapability"],
    "control_state": ["controls.ControlState"],
    "acceptance": ["risk.RiskAcceptance"],
    "whitelist": ["risk.Whitelist"],
    "acceptance_pool": ["risk.PoolItem"],
    # The remediation checklist (a to-do list: posture/worklist.py). It changes no finding, so the findings are not part
    # of the image.
    "remediation": ["posture.RemediationItem"],
    "software_whitelist": ["software.SoftwareWhitelist"],
    "stig_scope": ["stigs.ExcludedBenchmark"],
    "system": ["core.System"],
    "everything": [spec.key for spec in SPECS if spec.scope is not None],
    "tailoring": ["setting.tailoring"],
    "host_firewall": ["setting.host_firewall"],
    "directory_scope": ["setting.directory_scope"],
    "catalog": ["catalog.capability", "catalog.component", "catalog.mapping"],
}


def touch_for(groups, system_id: int | None, *, existence: bool = False) -> list[list]:
    """The [[spec key, ATO id or None], ...] list for the named groups, parents first."""
    keys: list[str] = []
    for group in groups:
        for key in GROUPS[group]:
            if key not in keys:
                keys.append(key)
    keys.sort(key=ORDER.__getitem__)
    touch = [[key, system_id if SPEC[key].per_ato else None] for key in keys]
    if existence and system_id is not None:
        touch.append([EXISTS, system_id])
    return touch


def overlap(a: list[list], b: list[list]) -> bool:
    left = {(key, sid) for key, sid in a}
    right = {(key, sid) for key, sid in b}
    if left & right:
        return True
    for one, other in ((left, right), (right, left)):
        for key, sid in one:
            if key == EXISTS and any(s == sid for _, s in other):
                return True
    return False


# --------------------------------------------------------------------------- #
# Before-images
# --------------------------------------------------------------------------- #
def _encode(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, (date, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, uuid.UUID):
        return str(value)
    raise TypeError(f"cannot store {type(value).__name__} in an undo image")


def _fields(model) -> list[models.Field]:
    return list(model._meta.concrete_fields)


def _decoder(field: models.Field):
    if isinstance(field, models.DateTimeField):
        return lambda v: datetime.fromisoformat(v) if isinstance(v, str) else v
    if isinstance(field, models.DateField):
        return lambda v: date.fromisoformat(v) if isinstance(v, str) else v
    if isinstance(field, models.TimeField):
        return lambda v: time.fromisoformat(v) if isinstance(v, str) else v
    if isinstance(field, models.DecimalField):
        return lambda v: Decimal(v) if isinstance(v, str) else v
    return None


def _root() -> Path:
    root = Path(settings.UNDO_DIR)
    root.mkdir(parents=True, exist_ok=True)
    return root


def write_image(touch: list[list]) -> tuple[str, int]:
    """Save the current rows of everything in `touch`. Returns (file name, size in bytes)."""
    name = f"{timezone.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:10]}.json.gz"
    path = _root() / name
    partial = path.with_suffix(".part")
    with gzip.open(partial, "wt", encoding="utf-8", compresslevel=1) as out:
        out.write(json.dumps({"v": 1, "touch": touch}) + "\n")
        for key, system_id in touch:
            if key == EXISTS:
                continue
            spec = SPEC[key]
            names = [f.attname for f in _fields(spec.model)]
            out.write(json.dumps({"spec": key, "system": system_id, "fields": names}) + "\n")
            chunk: list[tuple] = []
            for row in spec.rows(system_id).order_by("pk").values_list(*names).iterator(chunk_size=CHUNK):
                chunk.append(row)
                if len(chunk) >= CHUNK:
                    out.write(json.dumps({"rows": chunk}, default=_encode, separators=(",", ":")) + "\n")
                    chunk = []
            if chunk:
                out.write(json.dumps({"rows": chunk}, default=_encode, separators=(",", ":")) + "\n")
            out.write(json.dumps({"end": key}) + "\n")
    os.replace(partial, path)
    return name, path.stat().st_size


def _read_image(name: str):
    """Yield (spec key, ATO id, field names, [row chunks])-style events from an image, table by table."""
    path = _root() / name
    if not name or not path.is_file():
        raise UndoError("The saved state for this entry is no longer on disk.")
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        header = json.loads(fh.readline())
        if header.get("v") != 1:
            raise UndoError("The saved state was written by a different version and cannot be read.")
        current = None
        chunks: list[list] = []
        for line in fh:
            record = json.loads(line)
            if "spec" in record:
                current, chunks = record, []
            elif "rows" in record:
                chunks.append(record["rows"])
            elif "end" in record and current is not None:
                yield current["spec"], current["system"], current["fields"], chunks
                current = None


def _restore_table(spec: Spec, system_id, names: list[str], chunks: list[list]) -> None:
    model = spec.model
    fields = {f.attname: f for f in _fields(model)}
    unknown = [n for n in names if n not in fields]
    if unknown:
        raise UndoError(f"The saved state does not match the current version of {spec.label} (field {unknown[0]}).")
    decoders = [(i, _decoder(fields[n])) for i, n in enumerate(names)]
    decoders = [(i, d) for i, d in decoders if d is not None]
    pk_name = model._meta.pk.attname
    pk_index = names.index(pk_name)

    def build(rows: list[list]) -> list:
        objects = []
        for row in rows:
            for index, decode in decoders:
                if row[index] is not None:
                    row[index] = decode(row[index])
            objects.append(model(**dict(zip(names, row))))
        return objects

    current = spec.rows(system_id)
    if spec.sync:
        keep = {row[pk_index] for rows in chunks for row in rows}
        extra = [pk for pk in current.values_list("pk", flat=True) if pk not in keep]
        for start in range(0, len(extra), 500):
            model._base_manager.filter(pk__in=extra[start:start + 500]).delete()
        update = [n for n in names if n != pk_name]
        for rows in chunks:
            model._base_manager.bulk_create(build(rows), batch_size=500, update_conflicts=True,
                                            unique_fields=[pk_name], update_fields=update)
    else:  # the caller has already emptied this table for the ATO (children before parents)
        for rows in chunks:
            model._base_manager.bulk_create(build(rows), batch_size=1000)


def restore_image(name: str) -> list[int]:
    """Put back every table in the image. Returns the ids of the ATOs it covered."""
    tables = [table for table in _read_image(name) if table[0] in SPEC]         # (a kind of record this release no longer has is left out)
    systems = sorted({sid for _, sid, _, _ in tables if sid is not None})
    with transaction.atomic():
        # Children first: clear the tables that are replaced wholesale, so their parents can be synchronised.
        for key, system_id, _names, _chunks in sorted(tables, key=lambda t: -ORDER[t[0]]):
            spec = SPEC[key]
            if not spec.sync:
                rows = spec.rows(system_id)
                rows._raw_delete(rows.db)
        for key, system_id, names, chunks in sorted(tables, key=lambda t: ORDER[t[0]]):
            _restore_table(SPEC[key], system_id, names, chunks)
        _relink(systems)
    return systems


def _relink(system_ids: list[int]) -> None:
    """After an ATO row is restored, point the history entries that lost their link back at it."""
    System = apps.get_model("core.System")
    Job = apps.get_model("ingest.Job")
    for system in System.objects.filter(pk__in=system_ids):
        for action in Action.objects.filter(system__isnull=True, system_label=system.acronym):
            if any(sid == system.pk for _, sid in action.touch):
                Action.objects.filter(pk=action.pk).update(system=system)
                Job.objects.filter(action=action, system__isnull=True).update(system=system)


def _remove(name: str) -> None:
    if name:
        try:
            (_root() / name).unlink(missing_ok=True)
        except OSError:
            log.warning("could not remove undo image %s", name)


# --------------------------------------------------------------------------- #
# Recording
# --------------------------------------------------------------------------- #
def begin(*, username: str = "", user=None, kind: str, label: str, system=None, groups=(), touch: list[list] | None = None,
          detail: dict | None = None, existence: bool = False) -> Action:
    """Save the before-image and open a history entry. Call `finish` or `discard` afterwards."""
    if touch is None:
        touch = touch_for(groups, system.pk if system is not None else None, existence=existence)
    name, size = write_image(touch)
    if user is not None and not getattr(user, "is_authenticated", False):
        user = None
    return Action.objects.create(
        user=user,
        username=(username or (user.get_username() if user else ""))[:150],
        system=system,
        system_label=(system.acronym if system is not None else "")[:40],
        kind=kind[:40],
        label=label[:300],
        detail=detail or {},
        touch=touch,
        snapshot=name,
        snapshot_bytes=size,
    )


def finish(action: Action, *, label: str | None = None, detail: dict | None = None) -> Action:
    """The change is done: later undone entries it overlaps can no longer be redone."""
    fields = []
    if label:
        action.label = label[:300]
        fields.append("label")
    if detail:
        action.detail = {**(action.detail or {}), **detail}
        fields.append("detail")
    if fields:
        action.save(update_fields=fields)
    for other in Action.objects.filter(state=Action.State.UNDONE).exclude(redo_snapshot=""):
        if overlap(action.touch, other.touch):
            _remove(other.redo_snapshot)
            Action.objects.filter(pk=other.pk).update(redo_snapshot="")
    DataVersion.bump()
    prune()
    return action


def discard(action: Action) -> None:
    """The change did not happen (it failed, or changed nothing): forget the entry."""
    _remove(action.snapshot)
    _remove(action.redo_snapshot)
    if action.pk:
        Action.objects.filter(pk=action.pk).delete()


@contextmanager
def record(request, kind: str, label: str, *, system=None, groups=(), detail: dict | None = None, existence: bool = False):
    """Wrap a change made inside one request so that it lands in the undo history.

        with undo.record(request, "capability.apply", f"Applied {name}", system=system, groups=["capabilities"]):
            ...change rows...

    The change and its history entry are one transaction: if the body raises, neither is kept.
    """
    assert_idle(touch_for(groups, system.pk if system is not None else None, existence=existence))
    user = getattr(request, "user", None)
    name = ""
    try:
        with transaction.atomic():
            action = begin(user=user, kind=kind, label=label, system=system, groups=groups, detail=detail, existence=existence)
            name = action.snapshot
            yield action
    except Exception:
        _remove(name)
        raise
    finish(action)
    _after_change([sid for _, sid in action.touch if sid is not None])


def record_created_system(request, system, label: str) -> Action:
    """History entry for a new ATO: undoing it removes the ATO again."""
    touch = touch_for(["system"], system.pk, existence=True)
    user = getattr(request, "user", None)
    # The before-image of a row that did not exist is empty; write it as such.
    name, size = _empty_image(touch)
    action = Action.objects.create(
        user=user if getattr(user, "is_authenticated", False) else None,
        username=user.get_username() if getattr(user, "is_authenticated", False) else "",
        system=system, system_label=system.acronym[:40], kind="ato.create", label=label[:300],
        touch=touch, snapshot=name, snapshot_bytes=size,
    )
    return finish(action)


def _empty_image(touch: list[list]) -> tuple[str, int]:
    name = f"{timezone.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:10]}.json.gz"
    path = _root() / name
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=1) as out:
        out.write(json.dumps({"v": 1, "touch": touch}) + "\n")
        for key, system_id in touch:
            if key == EXISTS:
                continue
            names = [f.attname for f in _fields(SPEC[key].model)]
            out.write(json.dumps({"spec": key, "system": system_id, "fields": names}) + "\n")
            out.write(json.dumps({"end": key}) + "\n")
    return name, path.stat().st_size


def assert_idle(touch: list[list]) -> None:
    """Refuse a change while a queued or running job works on the same data."""
    Job = apps.get_model("ingest.Job")
    systems = {sid for _, sid in touch if sid is not None}
    for job in Job.objects.filter(status__in=["queued", "running"]).select_related("action"):
        if job.action_id:
            busy = overlap(touch, job.action.touch)
        else:  # an upload that has not been looked at yet may touch anything of its ATO
            busy = job.system_id in systems
        if busy:
            raise UndoError("An import or undo is still running on this data. Try again when it has finished.")


# --------------------------------------------------------------------------- #
# Undo / redo
# --------------------------------------------------------------------------- #
def blockers(action: Action) -> list[Action]:
    """Later, still-applied entries that must be undone before this one can be."""
    later = Action.objects.filter(pk__gt=action.pk, state=Action.State.APPLIED)
    return [other for other in later if overlap(action.touch, other.touch)]


def can_undo(action: Action) -> tuple[bool, str]:
    if action.state != Action.State.APPLIED:
        return False, "Already undone."
    if not action.snapshot or not (_root() / action.snapshot).is_file():
        return False, "Its saved state has been cleared (older than the history that is kept)."
    blocking = blockers(action)
    if blocking:
        return False, f"Undo the later change first: {blocking[-1].label}"
    # Putting the asset table of an ATO back as it was would delete the record of a system that a deployment added since,
    # from under the deployment that holds it (deployment/services.py says which stand in the way).
    try:
        from deployment.services import blocks_undo

        held = blocks_undo(action)
    except Exception:  # noqa: BLE001 - the history page must open whatever the state of another module
        log.exception("could not ask the deployments whether history entry %s can be undone", action.pk)
        held = ""
    if held:
        return False, held
    return True, ""


def can_redo(action: Action) -> tuple[bool, str]:
    if action.state != Action.State.UNDONE:
        return False, "Not undone."
    if not action.redo_snapshot or not (_root() / action.redo_snapshot).is_file():
        return False, "A later change replaced the state this would return to."
    if blockers(action):
        return False, "A later change was made to the same data."
    earlier = Action.objects.filter(pk__lt=action.pk, state=Action.State.UNDONE).exclude(redo_snapshot="")
    for other in earlier:
        if overlap(action.touch, other.touch):
            return False, f"Redo the earlier change first: {other.label}"
    return True, ""


def undo(action: Action, username: str = "") -> Action:
    ok, why = can_undo(action)
    if not ok:
        raise UndoError(why)
    redo_name, _size = write_image(action.touch)
    try:
        systems = restore_image(action.snapshot)
    except Exception:
        _remove(redo_name)
        raise
    _remove(action.redo_snapshot)
    action.redo_snapshot = redo_name
    action.state = Action.State.UNDONE
    action.undone_at = timezone.now()
    action.undone_by = username[:150]
    action.save(update_fields=["redo_snapshot", "state", "undone_at", "undone_by"])
    _after_change(systems or [sid for _, sid in action.touch if sid is not None])
    return action


def redo(action: Action, username: str = "") -> Action:
    ok, why = can_redo(action)
    if not ok:
        raise UndoError(why)
    systems = restore_image(action.redo_snapshot)
    _remove(action.redo_snapshot)
    action.redo_snapshot = ""
    action.state = Action.State.APPLIED
    action.undone_at = None
    action.undone_by = ""
    action.save(update_fields=["redo_snapshot", "state", "undone_at", "undone_by"])
    _after_change(systems or [sid for _, sid in action.touch if sid is not None])
    return action


def _after_change(system_ids) -> None:
    """Bring the derived data in line with what was just changed or restored: which findings are risk accepted or
    whitelisted and which STIGs count (the marks are rebuilt, never restored),
    then today's posture snapshot.

    An action that names no ATO (the capability catalog) can change every ATO's posture.
    """
    ids = sorted({sid for sid in system_ids if sid is not None})
    try:
        from . import derived

        if ids:
            System = apps.get_model("core.System")
            for system in System.objects.filter(pk__in=ids):
                derived.refresh(system)
        else:
            derived.refresh_all()
    except Exception:  # derived data: the daily pass rebuilds it; the change itself stands
        log.exception("could not rebuild the derived marks after a change")
    DataVersion.bump()
    try:
        from posture.services import refresh_snapshots

        refresh_snapshots(ids or None)
    except Exception:  # a trend point must never make an undo fail
        log.exception("could not refresh posture snapshots after a change")


def last_undoable() -> Action | None:
    """The newest entry that can be undone right now (what the Undo button acts on)."""
    for action in Action.objects.filter(state=Action.State.APPLIED)[:15]:
        if can_undo(action)[0]:
            return action
    return None


def last_redoable() -> Action | None:
    for action in Action.objects.filter(state=Action.State.UNDONE).exclude(redo_snapshot="").order_by("undone_at")[:15]:
        if can_redo(action)[0]:
            return action
    return None


def prune() -> None:
    """Keep the before-images of the newest entries only, within the disk budget (Administration, Storage and retention)."""
    from . import retention

    keep, budget = retention.undo_limits()
    used = 0
    kept = 0
    for action in Action.objects.exclude(snapshot="").order_by("-id"):
        size = action.snapshot_bytes or 0
        if kept < keep and used + size <= budget:
            kept += 1
            used += size
            continue
        _remove(action.snapshot)
        _remove(action.redo_snapshot)
        Action.objects.filter(pk=action.pk).update(snapshot="", redo_snapshot="")
    # Files left behind by an interrupted write.
    known = set(Action.objects.exclude(snapshot="").values_list("snapshot", flat=True)) | set(
        Action.objects.exclude(redo_snapshot="").values_list("redo_snapshot", flat=True)
    )
    cutoff = timezone.now().timestamp() - 3600
    for path in _root().glob("*"):
        if path.name not in known and path.stat().st_mtime < cutoff:
            try:
                path.unlink()
            except OSError:
                pass
