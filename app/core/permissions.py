"""Role-based access control.

Six roles. Three of them are a strict order of what may be changed, as before:

    viewer   read-only: every page and export
    analyst  + create and edit ATOs, upload evidence, apply capabilities, mark controls, undo and redo (the ISSO)
    admin    + users, the audit log (system owner)

and three are the people of an assessment, each ranked with the one above whose reach it shares:

    issm       an analyst who also signs the readiness checklist off
    validator  a viewer who may also launch health scans and answer the checklist items that decide whether a
               system is ready to deploy
    sca        a viewer who may also record the assessor's determination on every checklist item, and sign that off

`has_role` and `require_role` ask for a rank ("at least an analyst"); `can` asks for one of the abilities below, which
is how a page is the same for all of them with different things to do on it. In New System Certification the ISSO does the
work (adds the systems, hands evidence in, asks for an exception), the validator and the SCA review it (validate
evidence, assess a requirement), and the ISSM decides (approves an exception, authorizes the deployment). The
administrator may do all of it and keeps the checklist templates.
"""
from __future__ import annotations

from functools import wraps

from django.core.exceptions import PermissionDenied

ROLE_RANK = {"viewer": 1, "sca": 1, "validator": 1, "analyst": 2, "issm": 2, "admin": 3}
# What a person may do beyond reading, by role.
ABILITIES = {
    "answer": {"analyst", "issm", "admin"},                      # answer any checklist item, set the CCB's versions, describe a network device
    "answer_validation": {"analyst", "issm", "admin", "validator"},   # ... the items of System health
    "validate": {"analyst", "issm", "admin", "validator"},       # launch a health scan, keep the subnets
    "assess": {"sca", "admin"},                                  # record the assessor's determination
    "signoff_issm": {"issm", "admin"},
    "signoff_sca": {"sca", "admin"},
    "signoff_validator": {"validator", "issm", "admin"},
    # New system certification (deployment/). Doing the work, looking at the work and deciding on it are three parts, and the
    # organization's policy may ask that no one person plays two of them on the same thing (deployment/gate.py `policy`).
    "deploy_manage": {"analyst", "issm", "admin"},               # make a deployment, add systems, work a checklist, ask for N/A or an exception
    "deploy_evidence": {"analyst", "issm", "admin", "validator"},   # hand evidence in
    "deploy_review": {"issm", "sca", "validator", "admin"},      # validate evidence, record an assessment of a requirement
    "deploy_decide": {"issm", "admin"},                          # approve or refuse N/A and exceptions; authorize a deployment
    "templates": {"admin"},                                      # keep the checklist templates
    # ISSM / SCA review: what an assessor makes of a control
    "assess_control": {"sca", "issm", "admin"},
}


# The same, in words, for the page that shows an administrator what each role may do (Administration, Role Management).
# A test holds the two together: an ability without a sentence here fails it.
ABILITY_LABEL = {
    "answer": "Answer the inspection checklist, set the approved versions, describe a network device",
    "answer_validation": "Answer the system health items of the checklist",
    "validate": "Launch health scans and keep the subnets",
    "assess": "Record concur / do not concur on a checklist answer",
    "signoff_issm": "Sign the inspection checklist off as ISSM",
    "signoff_sca": "Sign the assessment off as SCA",
    "signoff_validator": "Sign system health off",
    "deploy_manage": "Create a deployment, add systems, work a deployment checklist, ask for an exception",
    "deploy_evidence": "Hand evidence in for a deployment",
    "deploy_review": "Validate evidence and assess a deployment requirement",
    "deploy_decide": "Decide on exceptions and authorize a deployment",
    "templates": "Keep the checklist templates and the deployment policy",
    "assess_control": "Record an assessment of a control",
}
# What a rank may do, lowest first: each holds what the ones before it hold.
RANK_LABEL = [
    (1, "Read every page and export"),
    (2, "Create and edit ATOs, import evidence, run scans, apply capabilities, keep the POA&M and risk acceptances, undo and redo"),
    (3, "Manage users and roles, the settings, integrations and the audit log"),
]
ROLE_ABOUT = {
    "admin": "The system owner: everything, including how the installation is set up.",
    "issm": "Oversees the program: does what an ISSO does, and also signs off, assesses controls, decides on exceptions and authorizes deployments.",
    "analyst": "The ISSO: does the day-to-day work on a boundary.",
    "validator": "Reads everything; launches health scans, signs system health off and reviews deployment evidence.",
    "sca": "The assessor: reads everything, and records determinations on answers, controls and deployment requirements.",
    "viewer": "Reads everything and changes nothing.",
}


def role_matrix() -> list[dict]:
    """Every role with what it may do, for the page that shows it: the rank's permissions and the abilities beyond it."""
    order = ["admin", "issm", "analyst", "sca", "validator", "viewer"]
    return [{"key": role, "rank": ROLE_RANK[role], "about": ROLE_ABOUT[role],
             "ranks": [text for rank, text in RANK_LABEL if rank <= ROLE_RANK[role]],
             "abilities": [ABILITY_LABEL[name] for name in ABILITIES if role in ABILITIES[name]]} for role in order]


def can(user, ability: str) -> bool:
    """Whether the signed-in person may do one of the things in ABILITIES."""
    if not getattr(user, "is_authenticated", False):
        return False
    return getattr(user, "role", "") in ABILITIES[ability]


def require_ability(ability: str):
    """View decorator: 403 unless the signed-in user may do `ability`."""

    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not can(request.user, ability):
                raise PermissionDenied("Your role does not allow this.")
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def has_role(user, role: str) -> bool:
    if not getattr(user, "is_authenticated", False):
        return False
    return ROLE_RANK.get(getattr(user, "role", ""), 0) >= ROLE_RANK[role]


def programs_for(user, role: str = "analyst"):
    """The ATOs (programs) a person may change at `role`, as a queryset. A role is held for every ATO alike, so this is
    every active ATO when the person holds the role, and none otherwise. (The one place to narrow it, should access ever
    be given program by program.)"""
    from core.models import System

    return System.objects.filter(is_active=True).order_by("acronym") if has_role(user, role) else System.objects.none()


def require_role(role: str):
    """View decorator: 403 unless the signed-in user holds at least `role`."""

    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if not has_role(request.user, role):
                raise PermissionDenied(f"This action requires the {role} role.")
            return view(request, *args, **kwargs)

        return wrapper

    return decorator


def abilities(user) -> dict:
    """What a person may do on the pages that are shared by every role (the checklist, system health, a control)."""
    return {
        "role": getattr(user, "role", ""),
        "can_answer": can(user, "answer"), "can_answer_validation": can(user, "answer_validation"), "can_assess": can(user, "assess"),
        "can_validate": can(user, "validate"), "can_assess_control": can(user, "assess_control"),
        "can_sign": [name for name, ability in (("issm", "signoff_issm"), ("sca", "signoff_sca"), ("validator", "signoff_validator")) if can(user, ability)],
    }
