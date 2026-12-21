from __future__ import annotations

from django.db import models
from django.utils import timezone


class RiskAcceptance(models.Model):
    """A risk the Authorizing Official has accepted for one ATO, and the findings it covers.

    An acceptance names *where* it applies (operating systems, hosts) and *what* it covers (scan
    plugins, CVEs, STIG benchmarks, rules). A finding that falls under an acceptance in effect is
    marked as risk accepted (risk/services.py): it is listed and counted on its own, and it no
    longer counts as an open finding. When the acceptance expires or is suspended, its findings
    count as open again.

    No `auto_now` fields: an undo must bring back the stored values exactly (core/undo.py).
    """

    class Scope(models.TextChoices):
        BOTH = "both", "Scan findings and STIG findings"
        VULN = "vuln", "Scan findings (vulnerabilities) only"
        STIG = "stig", "STIG findings only"

    class Limit(models.IntegerChoices):
        ALL = 4, "Every severity"
        HIGH = 3, "High and below (not critical)"
        MEDIUM = 2, "Medium and below (not CAT I)"
        LOW = 1, "Low only (CAT III)"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="risk_acceptances")
    title = models.CharField(max_length=200, help_text="What was accepted, as the decision names it. e.g. CentOS 7 past end of life.")
    scope = models.CharField("Applies to", max_length=4, choices=Scope.choices, default=Scope.BOTH)

    # Where it applies. Empty: every asset of the ATO. An operating system and hosts both given: an asset must match both.
    # `os_terms` are words looked for in what an asset reports; `os_labels` are operating systems exactly as detected
    # (core/oslabel.py: product and major release). Either kind matching is enough.
    os_terms = models.JSONField(default=list, blank=True)
    os_labels = models.JSONField(default=list, blank=True)
    host_terms = models.JSONField(default=list, blank=True)
    # What it covers on those assets. All empty: every finding of the kinds in `scope`.
    # Any one of them matching is enough.
    plugin_ids = models.JSONField(default=list, blank=True)
    plugin_families = models.JSONField(default=list, blank=True)
    cves = models.JSONField(default=list, blank=True)
    benchmark_terms = models.JSONField(default=list, blank=True)
    rule_ids = models.JSONField(default=list, blank=True)
    text_terms = models.JSONField(default=list, blank=True)
    max_severity = models.PositiveSmallIntegerField("Highest severity covered", choices=Limit.choices, default=Limit.ALL)

    # The decision.
    justification = models.TextField(help_text="Why the risk is acceptable and what mitigates it, as the acceptance states it.")
    approved_by = models.CharField("Accepted by", max_length=200, help_text="Name and role of who accepted the risk, e.g. the Authorizing Official.")
    reference = models.CharField(max_length=200, blank=True, help_text="Where the decision is recorded: memo number, eMASS POA&M item, artifact name.")
    approved_on = models.DateField("Accepted on", null=True, blank=True)
    expires_on = models.DateField("Expires", null=True, blank=True, help_text="Last day the acceptance is in effect. Empty: until it is removed.")
    is_active = models.BooleanField("In effect", default=True, help_text="Clear to suspend the acceptance without deleting it.")
    # Recorded with one click from the list of operating systems: the decision's own details are still to be entered.
    quick = models.BooleanField(default=False)

    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    updated_by = models.CharField(max_length=150, blank=True)
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["system", "title", "id"]
        verbose_name = "risk acceptance"

    def __str__(self) -> str:
        return self.title

    TERM_FIELDS = ("os_terms", "os_labels", "host_terms", "plugin_ids", "plugin_families", "cves", "benchmark_terms", "rule_ids", "text_terms")
    WHERE_FIELDS = ("os_terms", "os_labels", "host_terms")
    VULN_FIELDS = ("plugin_ids", "plugin_families", "cves")
    STIG_FIELDS = ("benchmark_terms", "rule_ids")

    @property
    def covers_vulns(self) -> bool:
        return self.scope in (self.Scope.BOTH, self.Scope.VULN)

    @property
    def covers_stigs(self) -> bool:
        return self.scope in (self.Scope.BOTH, self.Scope.STIG)

    @property
    def is_expired(self) -> bool:
        return bool(self.expires_on and self.expires_on < timezone.localdate())

    @property
    def is_live(self) -> bool:
        """In effect today: switched on and not past its last day."""
        return self.is_active and not self.is_expired

    @property
    def days_left(self) -> int | None:
        return (self.expires_on - timezone.localdate()).days if self.expires_on else None

    @property
    def state(self) -> str:
        if not self.is_active:
            return "suspended"
        return "expired" if self.is_expired else "live"

    @property
    def state_label(self) -> str:
        return {"live": "In effect", "expired": "Expired", "suspended": "Suspended"}[self.state]

    @property
    def state_tone(self) -> str:
        return {"live": "good", "expired": "critical", "suspended": "muted"}[self.state]


class Whitelist(models.Model):
    """A host, or every host of an operating system, whose scan findings are left out of an ATO's counts.

    Recorded once from the host list on the Vulnerabilities page, an entry keeps applying to every later
    scan: it names the host (or the operating system) and not a scan, so nothing has to be ticked again
    after an upload. Its findings are marked like risk-accepted ones (risk/services.py) and so drop out
    of every open count, score and chart; they are listed apart as whitelisted.

    No `auto_now` fields: an undo must bring back the stored values exactly (core/undo.py).
    """

    class Kind(models.TextChoices):
        HOST = "host", "Host"
        OS = "os", "Operating system"

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="whitelist")
    kind = models.CharField(max_length=4, choices=Kind.choices)
    # The asset's host name key (core.Asset.hostname), or the operating system as detected (core.Asset.os_label).
    value = models.CharField(max_length=255)
    note = models.CharField(max_length=300, blank=True)
    created_by = models.CharField(max_length=150, blank=True)
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["system", "kind", "value"]
        constraints = [models.UniqueConstraint(fields=["system", "kind", "value"], name="uniq_whitelist_entry")]

    def __str__(self) -> str:
        return f"{self.get_kind_display()}: {self.value}"


class PoolItem(models.Model):
    """A STIG rule waiting for a risk acceptance decision: one line of an ATO's risk acceptance pool.

    Rules that cannot be fixed are put in the pool, the pool is exported as the request that is
    forwarded for a decision, and when the decision comes back the pool is committed: one risk
    acceptance is recorded that names every rule in it, which accepts the findings of those rules
    on every checklist of the ATO, those on file and those uploaded later. Until then a rule in
    the pool changes nothing: its findings count as open.

    No `auto_now` fields: an undo must bring back the stored values exactly (core/undo.py).
    """

    system = models.ForeignKey("core.System", on_delete=models.CASCADE, related_name="acceptance_pool")
    rule = models.ForeignKey("stigs.Rule", on_delete=models.CASCADE, related_name="pool_items")
    # Why the risk is acceptable for this rule and what mitigates it: goes into the request and the acceptance.
    note = models.TextField(blank=True)
    added_by = models.CharField(max_length=150, blank=True)
    added_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["rule__severity", "rule__benchmark__title", "rule__vuln_num"]
        constraints = [models.UniqueConstraint(fields=["system", "rule"], name="uniq_pool_item")]

    def __str__(self) -> str:
        return f"{self.system}: {self.rule.vuln_num}"
