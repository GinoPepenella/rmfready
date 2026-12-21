"""Derived marks: what the stored decisions mean for the data that is on file right now.

A few things are recorded as decisions and applied to the data as marks, so that every count in the
application is one indexed filter away:

  * the operating system of an asset as one stable name (core/oslabel.py -> Asset.os_label),
  * which systems are still being brought in by a deployment (core.Asset.lifecycle -> Checklist.counted,
    Finding.counted and VulnFinding.counted: what is on file for such a system counts nowhere until the
    deployment is approved),
  * which STIGs an ATO has taken out of its metrics (stigs.ExcludedBenchmark -> Checklist.counted
    and Finding.counted),
  * nothing any more for the remediation checklist: until 5.6 a fix validated on an ISSO's word closed findings and
    completed POA&M items (Finding.remediated, PoamItem.closed_by). posture/worklist.reapply now only takes such
    marks off, so that an installation that used the feature reads as its evidence does,
  * which findings are risk accepted or whitelisted (risk/services.py -> the `accepted` marks).

`refresh` rebuilds all of them for one ATO, in that order (a whitelist of an operating system needs
the names first; a finding that was fixed is not one to accept). It is called after everything that
can change the answer: an import, an undo or redo, a change to a decision, and when the application
starts after an update.
"""
from __future__ import annotations

from .models import Asset, System
from .oslabel import os_label


def label_assets(system=None) -> int:
    """Give every asset the name of its operating system as the current rules read it. Returns how many changed."""
    assets = Asset.objects.all() if system is None else Asset.objects.filter(system=system)
    changed = []
    for asset in assets.only("id", "os_name", "os_label").iterator(chunk_size=2000):
        label = os_label(asset.os_name)
        if asset.os_label != label:
            asset.os_label = label
            changed.append(asset)
    if changed:
        Asset.objects.bulk_update(changed, ["os_label"], batch_size=500)
    return len(changed)


def refresh(system, cfg: dict | None = None, today=None) -> dict:
    """Rebuild every derived mark of one ATO."""
    from deployment.services import apply_lifecycle
    from posture.worklist import reapply as reapply_remediations
    from risk.services import reapply
    from stigs.services import apply_exclusions

    label_assets(system)
    apply_lifecycle(system)       # which systems are in the inventory and which are pending a deployment (the two below read it)
    apply_exclusions(system)
    reapply_remediations(system)
    return reapply(system, cfg, today)


def refresh_all(cfg: dict | None = None) -> int:
    """Rebuild the derived marks of every ATO, and note the day (risk acceptances expire by date)."""
    from django.utils import timezone

    from core.models import Setting
    from risk.services import DAY_KEY

    done = 0
    for system in System.objects.all():
        refresh(system, cfg)
        done += 1
    Setting.put(DAY_KEY, timezone.localdate().isoformat())
    return done
