"""The form a risk acceptance is entered with: lists are typed as text and stored as lists."""
from __future__ import annotations

from django import forms

from core.forms import DateInput

from . import services
from .models import RiskAcceptance


def _area(rows: int = 2, placeholder: str = "") -> forms.Textarea:
    return forms.Textarea(attrs={"rows": rows, "placeholder": placeholder})


class AcceptanceForm(forms.Form):
    title = forms.CharField(max_length=200, label="Title",
                            widget=forms.TextInput(attrs={"placeholder": "CentOS 7 past end of life on the legacy test stations"}))
    scope = forms.ChoiceField(choices=RiskAcceptance.Scope.choices, label="Applies to", initial=RiskAcceptance.Scope.BOTH)
    max_severity = forms.TypedChoiceField(
        choices=RiskAcceptance.Limit.choices, coerce=int, label="Highest severity covered", initial=RiskAcceptance.Limit.ALL,
        help_text="Critical and high scan findings count with CAT I STIG findings, medium with CAT II, low with CAT III.")

    os_terms = forms.CharField(
        required=False, label="Operating system contains", widget=_area(2, "CentOS Linux 7; Red Hat Enterprise Linux Server release 7"),
        help_text="Any of these, anywhere in the operating system an asset reports. Separate with a semicolon or a new line. "
                  "Empty: assets with any operating system.")
    os_labels = forms.CharField(
        required=False, label="Operating systems, as detected", widget=_area(1, "CentOS Linux 7; Microsoft Windows Server 2012 R2"),
        help_text="The product and major release exactly as the list of detected operating systems names it. This is what the "
                  "tick boxes on the Risk acceptance page record; it keeps applying when the hosts are patched and scanned again.")
    host_terms = forms.CharField(
        required=False, label="Hosts", widget=_area(2, "lab-ts-01, lab-ts-02, lab-legacy-*"),
        help_text="Host names, FQDNs or addresses; * stands for any characters at the start or end of a name. Empty: every asset "
                  "(that matches the operating system, when one is given).")

    plugin_ids = forms.CharField(required=False, label="Plugin IDs", widget=_area(1, "33850, 201456"),
                                 help_text="Scanner plugin numbers.")
    plugin_families = forms.CharField(required=False, label="Plugin family contains", widget=_area(1, "CentOS Local Security Checks; Red Hat Local Security Checks"),
                                      help_text="The plugin family as the scanner names it. Separate with a semicolon or a new line.")
    cves = forms.CharField(required=False, label="CVEs", widget=_area(1, "CVE-2024-6387"))
    benchmark_terms = forms.CharField(required=False, label="STIG title contains", widget=_area(1, "Red Hat Enterprise Linux 7"),
                                      help_text="Every unresolved check of the STIGs whose title contains one of these. Separate with a semicolon or a new line.")
    rule_ids = forms.CharField(required=False, label="STIG rules", widget=_area(1, "V-204392, RHEL-07-020230"),
                               help_text="Vuln IDs (V-…), STIG IDs (RHEL-07-…) or rule IDs (SV-…).")
    text_terms = forms.CharField(required=False, label="Plugin name or rule title contains", widget=_area(1, "Unsupported Version Detection"),
                                 help_text="Applies to scan findings by plugin name and to STIG findings by rule title.")

    justification = forms.CharField(widget=_area(4, "Why the risk is acceptable and what mitigates it, as the acceptance states it."),
                                    help_text="Shown with every finding it covers and in the register an assessor reads.")
    approved_by = forms.CharField(max_length=200, label="Accepted by", widget=forms.TextInput(attrs={"placeholder": "J. Smith, Authorizing Official"}))
    reference = forms.CharField(max_length=200, required=False, label="Recorded in",
                                widget=forms.TextInput(attrs={"placeholder": "AO memo 2026-014, eMASS POA&M item 12345"}))
    approved_on = forms.DateField(required=False, label="Accepted on", widget=DateInput())
    expires_on = forms.DateField(required=False, label="Expires", widget=DateInput(),
                                 help_text="Last day it is in effect; its findings count as open again the day after. Empty: until it is removed.")
    is_active = forms.BooleanField(required=False, initial=True, label="In effect",
                                   help_text="Clear to suspend the acceptance without deleting it.")

    WHERE = ("os_labels", "os_terms", "host_terms")
    SCANS = ("plugin_ids", "plugin_families", "cves")
    STIGS = ("benchmark_terms", "rule_ids")
    SHARED = ("text_terms",)
    DECISION = ("justification", "approved_by", "reference", "approved_on", "expires_on", "is_active")

    @classmethod
    def initial_from(cls, ra: RiskAcceptance) -> dict:
        data = {name: getattr(ra, name) for name in ("title", "scope", "max_severity", "justification", "approved_by", "reference",
                                                      "approved_on", "expires_on", "is_active")}
        for name in ("os_terms", "os_labels", "plugin_families", "benchmark_terms", "text_terms"):
            data[name] = "; ".join(getattr(ra, name) or [])
        for name in ("host_terms", "cves", "rule_ids"):
            data[name] = ", ".join(getattr(ra, name) or [])
        data["plugin_ids"] = ", ".join(str(p) for p in ra.plugin_ids or [])
        return data

    def clean_os_terms(self):
        return services.parse_terms(self.cleaned_data["os_terms"])

    def clean_os_labels(self):
        return services.parse_terms(self.cleaned_data["os_labels"])

    def clean_plugin_families(self):
        return services.parse_terms(self.cleaned_data["plugin_families"])

    def clean_benchmark_terms(self):
        return services.parse_terms(self.cleaned_data["benchmark_terms"])

    def clean_text_terms(self):
        terms = services.parse_terms(self.cleaned_data["text_terms"])
        short = [t for t in terms if len(t) < 4]
        if short:
            raise forms.ValidationError(f"Too short to be a safe match: {', '.join(short)}. Use at least four characters.")
        return terms

    def clean_host_terms(self):
        terms = services.parse_tokens(self.cleaned_data["host_terms"])
        if any(not t.strip("*") for t in terms):
            raise forms.ValidationError("A host pattern needs more than a *. Leave the field empty for every asset.")
        return terms

    def clean_rule_ids(self):
        return services.parse_tokens(self.cleaned_data["rule_ids"])

    def clean_plugin_ids(self):
        ids, bad = services.parse_plugin_ids(self.cleaned_data["plugin_ids"])
        if bad:
            raise forms.ValidationError(f"Not a plugin number: {', '.join(bad[:5])}.")
        return ids

    def clean_cves(self):
        ids, bad = services.parse_cves(self.cleaned_data["cves"])
        if bad:
            raise forms.ValidationError(f"Not a CVE identifier (CVE-2024-1234): {', '.join(bad[:5])}.")
        return ids

    def clean(self):
        data = super().clean()
        if self.errors:
            return data
        if not any(data.get(name) for name in RiskAcceptance.TERM_FIELDS):
            raise forms.ValidationError(
                "Say where the acceptance applies or what it covers: an operating system, hosts, plugins, CVEs, a STIG or rules. "
                "An acceptance of everything in the ATO is not recorded here.")
        scope = data.get("scope")
        if scope == RiskAcceptance.Scope.VULN and any(data.get(n) for n in self.STIGS) and not any(data.get(n) for n in self.WHERE + self.SCANS + self.SHARED):
            raise forms.ValidationError("It applies to scan findings only, but only STIG content is named. Change what it applies to, or name plugins.")
        if scope == RiskAcceptance.Scope.STIG and any(data.get(n) for n in self.SCANS) and not any(data.get(n) for n in self.WHERE + self.STIGS + self.SHARED):
            raise forms.ValidationError("It applies to STIG findings only, but only scan content is named. Change what it applies to, or name a STIG or rules.")
        if data.get("approved_on") and data.get("expires_on") and data["expires_on"] < data["approved_on"]:
            self.add_error("expires_on", "The expiry date is before the date it was accepted.")
        return data

    def apply_to(self, ra: RiskAcceptance) -> RiskAcceptance:
        """Copy the cleaned values onto an acceptance (not saved)."""
        for name, value in self.cleaned_data.items():
            setattr(ra, name, value)
        return ra
