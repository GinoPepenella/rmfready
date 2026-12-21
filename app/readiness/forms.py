from __future__ import annotations

import re

from django import forms
from django.utils import timezone

from core.models import Asset, normalize_hostname

from . import netdev
from .models import Baseline, DeviceInfo


class BaselineForm(forms.ModelForm):
    class Meta:
        model = Baseline
        fields = ["label", "category", "pattern", "approved", "sunset", "note"]
        help_texts = {
            "pattern": "How it is recognised among what is on file: words (or a regular expression) found in a STIG's title, a software title, or a device's "
                       "model. “windows 11”, “universal ?forwarder”, “c?9300”.",
            "approved": "One or more, separated by commas: an exact version (10.7.19), a pattern (10.7.*), a minimum (>= 9.2.1), a STIG release (V2R7).",
        }

    def clean_pattern(self):
        pattern = (self.cleaned_data.get("pattern") or "").strip()
        try:
            re.compile(pattern)
        except re.error as exc:
            raise forms.ValidationError(f"That is not a pattern this program can read ({exc}).") from exc
        return pattern

    def save(self, commit=True, by: str = ""):
        baseline = super().save(commit=False)
        if not baseline.key:
            stem = re.sub(r"[^a-z0-9]+", "-", baseline.label.lower()).strip("-")[:60] or "baseline"
            key, n = f"{baseline.category}-{stem}"[:76], 1
            while Baseline.objects.filter(key=key).exists():
                n += 1
                key = f"{baseline.category}-{stem}"[:72] + f"-{n}"
            baseline.key = key
        baseline.updated_by, baseline.updated_at = by[:150], timezone.now()
        if commit:
            baseline.save()
        return baseline


class DeviceForm(forms.ModelForm):
    """A network device for System verification: its own `show version` pasted in, or the versions typed."""

    hostname = forms.CharField(label="Name", max_length=255, help_text="The device's host name, as its checklists and scans name it.")
    ip_address = forms.CharField(label="IP address", max_length=64, required=False)
    raw = forms.CharField(label="Its own “show version”", required=False, widget=forms.Textarea(attrs={"rows": 8, "spellcheck": "false", "class": "mono"}),
                          help_text="Paste the output of show version (Cisco, Brocade / Ruckus, Juniper), show system info (Palo Alto) or get system status "
                                    "(Fortinet): the fields below are read from it. What you type below wins over what was read.")

    class Meta:
        model = DeviceInfo
        fields = ["hostname", "ip_address", "raw", "role", "vendor", "model", "family", "software", "software_version", "firmware_version", "serial", "note"]
        widgets = {"role": forms.Select(choices=[("", "Auto-detect"), ("switch", "Switch"), ("router", "Router"), ("firewall", "Firewall")])}

    def __init__(self, *args, system=None, asset: Asset | None = None, **kwargs):
        super().__init__(*args, **kwargs)
        self.system, self.asset = system, asset
        if asset is not None:
            self.fields["hostname"].initial = asset.hostname
            self.fields["hostname"].disabled = True
            self.fields["ip_address"].initial = asset.ip_address
        for name in ("vendor", "model", "family", "software", "software_version", "firmware_version", "serial"):
            self.fields[name].required = False

    def clean_hostname(self):
        if self.asset is not None:
            return self.asset.hostname
        name = normalize_hostname(self.cleaned_data.get("hostname"))
        if not name:
            raise forms.ValidationError("Give the device's name.")
        return name

    def clean(self):
        data = super().clean()
        told = netdev.parse(data.get("raw") or "")
        self.parsed = told
        if (data.get("raw") or "").strip() and not told.recognised:
            self.add_error("raw", "This does not read as the output of show version, show system info or get system status. Type the versions below instead.")
        # what was read fills in whatever was left empty
        for name in ("vendor", "model", "family", "software", "software_version", "firmware_version", "serial", "role"):
            if not (data.get(name) or "").strip() and getattr(told, name, ""):
                data[name] = getattr(told, name)
        if not (data.get("software_version") or data.get("firmware_version")):
            self.add_error("software_version", "Give the software version, the firmware version, or paste the device's own output above.")
        return data

    def save(self, commit=True, by: str = ""):
        device = super().save(commit=False)
        asset = self.asset
        if asset is None:
            asset, _created = Asset.objects.get_or_create(system=self.system, hostname=self.cleaned_data["hostname"], defaults={"kind": Asset.Kind.NETWORK})
        changed = []
        if self.cleaned_data.get("ip_address") and asset.ip_address != self.cleaned_data["ip_address"].strip():
            asset.ip_address = self.cleaned_data["ip_address"].strip()[:64]
            changed.append("ip_address")
        if asset.kind in (Asset.Kind.UNKNOWN, Asset.Kind.OTHER):
            asset.kind = Asset.Kind.NETWORK
            changed.append("kind")
        if not asset.os_name and (device.software or device.vendor):
            asset.os_name = " ".join(part for part in (device.vendor, device.software, device.software_version) if part)[:255]
            changed.append("os_name")
        if changed:
            asset.save(update_fields=changed)
        existing = DeviceInfo.objects.filter(asset=asset).first()
        if existing is not None and existing.pk != device.pk:
            device.pk = existing.pk
        device.asset = asset
        for name in ("vendor", "model", "family", "software", "software_version", "firmware_version", "serial", "role"):
            setattr(device, name, (self.cleaned_data.get(name) or "").strip())
        device.source = DeviceInfo.Source.SHOW if self.parsed.recognised else DeviceInfo.Source.MANUAL
        device.uptime = self.parsed.uptime[:120]
        device.verified_by, device.verified_at, device.updated_at = by[:150], timezone.now(), timezone.now()
        if commit:
            device.save()
        return device


class WorkbookForm(forms.Form):
    workbook = forms.FileField(label="Workbook (.xlsx)", help_text="The inspection readiness workbook: every tab is read, hidden ones too.")

    def clean_workbook(self):
        upload = self.cleaned_data["workbook"]
        if upload.size > 10 * 1024 * 1024:
            raise forms.ValidationError("A checklist workbook is a few dozen kilobytes; this file is over 10 MB.")
        if not upload.name.lower().endswith((".xlsx", ".xlsm")):
            raise forms.ValidationError("That is not an Excel workbook (.xlsx).")
        return upload
