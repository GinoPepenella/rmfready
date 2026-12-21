"""What the rest of the application tells the deployments: evidence was read (artifacts/services.py `after_job`)."""
from __future__ import annotations

from collections import defaultdict

from . import evaluate
from .models import Deployment, Event, Member


def after_evidence(job, artifacts: list) -> None:
    """The import that read these artifacts has ended. Each deployment they were uploaded for gets a line a file in its
    history, saying what became of the file, and is worked out again from the records as they are now.

    A deployment that these files were not uploaded for, and whose systems they nevertheless speak of (a scan of the
    whole ATO, imported under Import), is worked out again the next time somebody opens it: the data's version moved."""
    by_deployment: dict[int, list] = defaultdict(list)
    for artifact in artifacts:
        if artifact.deployment_id is not None:
            by_deployment[artifact.deployment_id].append(artifact)
    for deployment in Deployment.objects.filter(pk__in=list(by_deployment)).select_related("system"):
        members = {member.asset_id: member for member in Member.objects.filter(deployment=deployment).select_related("asset")}
        events = []
        for artifact in by_deployment[deployment.pk]:
            artifact.refresh_from_db()
            subjects = list(artifact.subjects.select_related("asset"))
            named = sorted({subject.asset.hostname for subject in subjects})
            words = f"{artifact.name}: {artifact.status_label.lower()}." + (f" {artifact.message}" if artifact.message else "")
            if named:
                words += f" It speaks of {', '.join(named[:6])}{'…' if len(named) > 6 else ''}."
            events.append(Event(deployment=deployment, asset_id=artifact.asset_id if artifact.asset_id in members else None,
                                system_label=members[artifact.asset_id].asset.hostname if artifact.asset_id in members else "", artifact=artifact, by="",
                                kind=f"evidence.{artifact.status}", text=words[:600],
                                detail={"status": artifact.status, "job": job.pk, "systems": [subject.asset_id for subject in subjects][:200],
                                        "not_read": (artifact.detail or {}).get("not_read", [])[:10], "errors": (artifact.detail or {}).get("errors", [])[:5]}))
        Event.objects.bulk_create(events)
        evaluate.run(deployment, force=True)
