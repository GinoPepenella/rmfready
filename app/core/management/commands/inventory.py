import re

from django.core.management.base import BaseCommand, CommandError

# What an update may legitimately rewrite: never compared. ("tailored values" is what a release up to 5.5 reported of
# the scoring settings an administrator had changed; 5.6 has none, and reports none.)
SETTINGS = ("tailored values",)


def inventory() -> dict:
    """What an installation holds, in the few numbers that show an update kept everything."""
    from accounts.models import User
    from controls.models import AppliedCapability, Capability, ControlState
    from core.models import Action, Asset, System
    from poam.models import PoamItem
    from risk.models import PoolItem, RiskAcceptance, Whitelist
    from software.models import SoftwareReport, SoftwareTitle, SoftwareWhitelist
    from stigs.models import Benchmark, Checklist, ExcludedBenchmark, Finding
    from vulns.models import Scan, VulnFinding

    return {
        "ATOs": System.objects.count(), "assets": Asset.objects.count(), "checklists": Checklist.objects.count(),
        "STIG results": Finding.objects.count(), "scans": Scan.objects.count(), "scan findings": VulnFinding.objects.count(),
        "POA&M items": PoamItem.objects.count(), "risk acceptances": RiskAcceptance.objects.count(),
        "capabilities applied": AppliedCapability.objects.count(), "capabilities added locally": Capability.objects.filter(builtin=False).count(),
        "benchmarks known": Benchmark.objects.count(), "accounts": User.objects.count(), "history entries": Action.objects.count(),
        # added with 2.2 (an older release does not report them, so they are not compared across that update)
        "whitelist entries": Whitelist.objects.count(), "rules in the acceptance pool": PoolItem.objects.count(),
        "whitelisted software titles": SoftwareWhitelist.objects.count(), "STIGs taken out of the metrics": ExcludedBenchmark.objects.count(),
        "software reports": SoftwareReport.objects.count(), "software titles": SoftwareTitle.objects.count(),
        "controls marked or noted": ControlState.objects.count(),
        **_added_with_4(),
        **_added_with_5(),
    }


def _added_with_4() -> dict:
    """What version 4 keeps (an older release does not report these, so they are not compared across that update)."""
    from epo.models import Server
    from readiness.models import Baseline, DeviceInfo, Response, Signoff
    from validation.models import Link, Subnet

    return {
        "checklist answers": Response.objects.exclude(answer="").count(), "checklist sign-offs": Signoff.objects.count(),
        "CCB baselines": Baseline.objects.count(), "network devices described": DeviceInfo.objects.count(), "subnets": Subnet.objects.count(),
        "topology links": Link.objects.count(), "ePO connections": Server.objects.count(),
    }


def _added_with_5() -> dict:
    """What version 5 keeps (an older release does not report these, so they are not compared across that update)."""
    from artifacts.models import Artifact
    from controls.models import ControlAssessment
    from deployment.models import Approval, Deployment, Disposition, Member, TemplateVersion

    return {
        "deployments": Deployment.objects.count(), "systems in deployments": Member.objects.count(), "deployment approvals": Approval.objects.count(),
        "exceptions asked for": Disposition.objects.count(), "evidence artifacts": Artifact.objects.count(), "control assessments": ControlAssessment.objects.count(),
        "checklist template versions": TemplateVersion.objects.count(),
    }


def parse_line(line: str) -> dict[str, int]:
    """The one-line form back into numbers ('3 ATOs · 1,204 assets' -> {'ATOs': 3, 'assets': 1204})."""
    found = {}
    for part in (line or "").split("·"):
        match = re.match(r"^\s*([\d,]+)\s+(.+?)\s*$", part)
        if match:
            found[match.group(2)] = int(match.group(1).replace(",", ""))
    return found


def losses(before: dict[str, int], after: dict[str, int]) -> list[str]:
    """What went down between two inventories, among the records both report."""
    return [f"{name}: {before[name]:,} before, {after[name]:,} after" for name in before
            if name in after and name not in SETTINGS and after[name] < before[name]]


class Command(BaseCommand):
    help = ("Print what the installation holds, on one line. With --compare '<the line an earlier run printed>': exit 1 when "
            "any kind of record is fewer than it was (what an update checks before it is accepted).")

    def add_arguments(self, parser):
        parser.add_argument("--compare", metavar="LINE", help="An inventory line printed earlier (by this or an older release).")

    def handle(self, *args, **options):
        now = inventory()
        line = " · ".join(f"{value:,} {name}" for name, value in now.items())
        if options["compare"] is None:
            self.stdout.write(line)
            return
        before = parse_line(options["compare"])
        if not before:
            raise CommandError("the line to compare with holds no figures")
        lost = losses(before, now)
        self.stdout.write(line)
        if lost:
            for item in lost:
                self.stderr.write(f"fewer than before: {item}")
            raise CommandError(f"{len(lost)} kind(s) of record are fewer than before the update")
        self.stdout.write(f"nothing was lost: all {sum(1 for n in before if n in now and n not in SETTINGS)} kinds of record compared are as many as before, or more")
