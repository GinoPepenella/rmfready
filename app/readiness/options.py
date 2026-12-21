"""(5.7) Two switches an administrator sets for the inspection checklist (Administration → Settings).

    show_manual   the items nothing on file can answer (a letter, a binder, a walk-through) are listed too. Off, the
                  default: the checklist is the items the data answers, in whole or in part (mapping.AUTO, ASSISTED).
    sca_review    the SCA concurs, or does not, with each answer. Off, the default: no item waits for the SCA, and
                  the SCA's column, filter, tile and count are not shown.

Neither moves a score. The inspection checklist is not part of the posture score (posture/engine.py reads the STIG
checklists, the scans, the controls, the POA&M and the evidence, never an inspection answer), and the one figure the
checklist page works out itself, "Borne out by the data", is the mean of the items the data measures, which a manual
item never is. The switches are installation-wide, kept by an administrator, and audited: no program sets them.
"""
from __future__ import annotations

from django.utils import timezone

from core.models import DataVersion, Setting

KEY = "readiness_options"
DEFAULTS = {"show_manual": False, "sca_review": False}
# Shown beside each switch on the settings page: one line, what it does.
ABOUT = {
    "show_manual": "List the checks the data cannot answer, to be answered by hand.",
    "sca_review": "The SCA concurs or does not with each answer; the SCA sign-off waits for all of them.",
}
LABEL = {"show_manual": "Show manual checks", "sca_review": "SCA review needed"}


def current() -> dict:
    stored = Setting.get(KEY, {}) or {}
    return {key: bool(stored.get(key, default)) for key, default in DEFAULTS.items()} | {"by": stored.get("by", ""), "at": stored.get("at", "")}


def show_manual() -> bool:
    return current()["show_manual"]


def sca_review() -> bool:
    return current()["sca_review"]


def save(values: dict, by: str) -> dict:
    """Keep the switches; returns what changed ({name: (before, after)})."""
    before = current()
    after = {key: bool(values.get(key, False)) for key in DEFAULTS}
    Setting.put(KEY, {**after, "by": by, "at": timezone.now().isoformat(timespec="seconds")})
    changed = {key: (before[key], after[key]) for key in DEFAULTS if before[key] != after[key]}
    if changed:
        DataVersion.bump()          # the lists, their counts and the review status are worked out again
    return changed
