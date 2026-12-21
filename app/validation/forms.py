from __future__ import annotations

from django import forms

from core.models import Asset

from .models import Link, Subnet


class SubnetForm(forms.ModelForm):
    class Meta:
        model = Subnet
        fields = ["name", "cidr", "vlan", "zone", "gateway", "shared", "description"]

    def __init__(self, *args, system=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.system = system
        self.instance.system = system or getattr(self.instance, "system", None)

    def clean(self):
        data = super().clean()
        cidr = data.get("cidr")
        if cidr and self.system is not None:
            from .models import parse_network

            try:
                normal = str(parse_network(cidr))
            except ValueError:
                return data
            if Subnet.objects.filter(system=self.system, cidr=normal).exclude(pk=self.instance.pk).exists():
                self.add_error("cidr", f"{normal} is a subnet of this ATO already.")
        return data


class LinkForm(forms.ModelForm):
    class Meta:
        model = Link
        fields = ["a_asset", "a_label", "kind", "b_asset", "b_label", "service", "note"]
        labels = {"a_asset": "From (an asset)", "a_label": "… or a name", "b_asset": "To (an asset)", "b_label": "… or a name"}

    def __init__(self, *args, systems=(), **kwargs):
        super().__init__(*args, **kwargs)
        assets = Asset.objects.filter(system__in=systems).select_related("system").order_by("system__acronym", "hostname")
        for name in ("a_asset", "b_asset"):
            self.fields[name].queryset = assets
            self.fields[name].required = False
            self.fields[name].label_from_instance = lambda asset: f"{asset.system.acronym} · {asset.hostname}"
            self.fields[name].empty_label = "(none: use the name)"
        self.fields["a_label"].help_text = self.fields["b_label"].help_text = "For something that is no asset of an ATO on file: an upstream router, a cross domain solution."
