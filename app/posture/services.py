"""Scorecards, daily snapshots and the trend series built from them."""
from __future__ import annotations

from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from core.models import DataVersion, System
from risk import services as risk_services

from .config import get_config
from .engine import Scorecard, score
from .facts import collect_facts
from .models import Snapshot


def scorecard_for(system: System, cfg: dict | None = None) -> Scorecard:
    """The posture of one ATO, cached until any data changes."""
    risk_services.ensure_current()  # an acceptance may have expired since yesterday
    key = f"scorecard:{system.pk}:{DataVersion.current()}"
    card = cache.get(key)
    if card is None:
        cfg = cfg or get_config()
        card = score(collect_facts(system, cfg), cfg)
        cache.set(key, card, 300)
    return card


def capability_lift(system: System, cfg: dict | None = None) -> dict | None:
    """What the capabilities applied to an ATO are worth: the score as it is, and as it would be with none applied.

    None when no capability is applied or there is nothing to score.
    """
    from controls.models import AppliedCapability

    if not AppliedCapability.objects.filter(system=system, status=AppliedCapability.Status.IMPLEMENTED).exists():
        return None
    key = f"lift:{system.pk}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        cfg = cfg or get_config()
        card = scorecard_for(system, cfg)
        bare = score(collect_facts(system, cfg, cached=False, applied=[]), cfg)
        if card.raw_score is None or bare.raw_score is None:
            found = {}
        else:
            parts = []
            for pillar in card.pillars:
                other = bare.pillar(pillar.key)
                if pillar.score is not None and other.score is not None and abs(pillar.score - other.score) >= 0.05:
                    parts.append({"label": pillar.label, "with": pillar.score, "without": other.score, "change": round(pillar.score - other.score, 1)})
            found = {
                "with": card.raw_score, "without": bare.raw_score, "change": round(card.raw_score - bare.raw_score, 1), "parts": parts,
                "controls_with": card.facts["controls"]["satisfied"], "controls_without": bare.facts["controls"]["satisfied"],
                "final_with": card.score, "final_without": bare.score,
            }
        cache.set(key, found, 300)
    return found or None


def headline(card: Scorecard) -> dict:
    """The few numbers every list, tile and trend line shows."""
    f = card.facts
    c = f["controls"]
    return {
        "score": card.score,
        "raw_score": card.raw_score,
        "grade": card.grade,
        "verdict": card.verdict,
        "passing": card.passing,
        "provisional": card.provisional,
        "cat1_stig": f["stig"]["cat1"]["open"],
        "cat2_stig": f["stig"]["cat2"]["open"],
        "cat3_stig": f["stig"]["cat3"]["open"],
        "critical": f["vuln"]["critical"],
        "high": f["vuln"]["high"],
        "medium": f["vuln"]["medium"],
        "low": f["vuln"]["low"],
        "overdue": f["vuln"]["cat1"]["overdue"],
        "kev": f["vuln"]["kev"],
        "controls_satisfied": c["satisfied"],
        "controls_partial": c.get("partial", 0),
        "controls_open": c["open"],
        "controls_poam": c["poam"],
        "controls_none": c["none"],
        "controls_accepted": c.get("accepted", 0),
        "controls_layered": c.get("layered", 0),
        "accepted_stig": f["stig"].get("accepted", 0),
        "accepted_vuln": (f["vuln"].get("accepted") or {}).get("total", 0),
        # (5.4.1) each vulnerability counted once (vulns/counting.py chooses which a page shows)
        **({"critical_unique": f["vuln"]["unique"]["critical"], "high_unique": f["vuln"]["unique"]["high"], "kev_unique": f["vuln"]["unique"]["kev"],
            "overdue_unique": f["vuln"]["unique"]["overdue1"]} if f["vuln"].get("unique") else {}),
        # (5.4) of the two above, what is risk accepted, and what an ongoing POA&M item documents (said apart)
        "risk_accepted": f["stig"].get("risk_accepted", f["stig"].get("accepted", 0)) + (f["vuln"].get("risk_accepted") or f["vuln"].get("accepted") or {}).get("total", 0),
        "documented": f["stig"].get("documented", 0) + (f["vuln"].get("documented") or {}).get("total", 0),
        "whitelisted_vuln": (f["vuln"].get("whitelisted") or {}).get("total", 0),
        "whitelisted_hosts": f["assets"].get("whitelisted", 0),
        "stigs_excluded": (f["stig"].get("excluded") or {}).get("benchmarks", 0),
        "poam_open": f["poam"]["open"],
        "poam_overdue": f["poam"]["overdue"],
        "assets": f["assets"]["total"],
    }


def refresh_snapshots(system_ids=None) -> int:
    """Rewrite today's snapshot row for the given ATOs (all active ones when None)."""
    systems = System.objects.filter(is_active=True)
    if system_ids is not None:
        systems = systems.filter(pk__in=list(system_ids))
    cfg = get_config()
    today = timezone.localdate()
    written = 0
    for system in systems:
        card = scorecard_for(system, cfg)
        data = {
            "headline": headline(card),
            "pillars": {p.key: p.score for p in card.pillars},
            "facts": card.facts,
        }
        Snapshot.objects.update_or_create(
            system=system, day=today,
            defaults={"taken_at": timezone.now(), "score": card.score, "raw_score": card.raw_score, "verdict": card.verdict, "data": data},
        )
        written += 1
    from core import retention

    keep_days = retention.value("snapshots")   # 0: keep every snapshot
    if keep_days:
        Snapshot.objects.filter(day__lt=today - timedelta(days=keep_days)).delete()
    return written


# The version of the scoring algorithm (posture/engine.py). Daily snapshots keep the facts they were scored from, so
# when the algorithm changes the history is scored again with it: a trend line then shows what changed in the
# evidence, not the day the arithmetic changed.
ALGORITHM = "3.0"
ALGORITHM_KEY = "scoring_algorithm"


def rescore_snapshots(force: bool = False) -> int:
    """Score every stored snapshot again from the facts it kept, once per version of the algorithm. Returns how many changed."""
    from core.models import Setting

    if not force and Setting.get(ALGORITHM_KEY, "") == ALGORITHM:
        return 0
    cfg = get_config()
    changed = unread = 0
    batch: list[Snapshot] = []
    for snap in Snapshot.objects.all().iterator(chunk_size=200):
        facts = (snap.data or {}).get("facts")
        if not isinstance(facts, dict) or not all(key in facts for key in ("assets", "stig", "vuln", "controls", "poam")):
            continue
        try:
            card = score(facts, cfg, gains=False)
        except Exception:  # a snapshot too old to read: it keeps the score it was given
            unread += 1
            continue
        if (snap.score, snap.raw_score, snap.verdict) == (card.score, card.raw_score, card.verdict):
            continue
        snap.score, snap.raw_score, snap.verdict = card.score, card.raw_score, card.verdict
        snap.data = {**snap.data, "headline": headline(card), "pillars": {p.key: p.score for p in card.pillars}}
        batch.append(snap)
        if len(batch) >= 200:
            Snapshot.objects.bulk_update(batch, ["score", "raw_score", "verdict", "data"])
            changed += len(batch)
            batch = []
    if batch:
        Snapshot.objects.bulk_update(batch, ["score", "raw_score", "verdict", "data"])
        changed += len(batch)
    Setting.put(ALGORITHM_KEY, ALGORITHM)
    if unread:
        import logging

        logging.getLogger(__name__).info("%s stored snapshot(s) could not be scored again and keep the score they were given", unread)
    return changed


def history(system: System, days: int = 90) -> list[Snapshot]:
    since = timezone.localdate() - timedelta(days=days)
    return list(Snapshot.objects.filter(system=system, day__gte=since).order_by("day"))


def series(snapshots: list[Snapshot], *keys: str) -> dict[str, list]:
    """Headline values over time: {'days': [...], key: [...]} (None where a day has no value)."""
    out: dict[str, list] = {"days": [s.day.isoformat() for s in snapshots]}
    for key in keys:
        out[key] = [(s.data.get("headline") or {}).get(key) for s in snapshots]
    return out


def delta(snapshots: list[Snapshot], key: str, days: int) -> float | None:
    """Change of a headline value against the snapshot from about `days` ago (None without history)."""
    if len(snapshots) < 2:
        return None
    latest = snapshots[-1]
    target = latest.day - timedelta(days=days)
    earlier = [s for s in snapshots[:-1] if s.day <= target]
    if not earlier:
        return None
    now = (latest.data.get("headline") or {}).get(key)
    then = (earlier[-1].data.get("headline") or {}).get(key)
    if now is None or then is None:
        return None
    return now - then
