from __future__ import annotations

import os
import re

from django import forms

from .linux import usable_name
from .models import Account, HostList, Repository, Scope
from .targets import parse, read_host_file

MAX_HOST_FILE = 2 * 1024 * 1024


SU_NAME = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}$")         # a Linux account name, as `su NAME` is given it (nothing a shell reads as more)


class AccountForm(forms.ModelForm):
    """A credential: what it is for (Windows, Linux or both), a user name and a password, and how it reaches root on a
    Linux host (sudo unless somebody says otherwise). Nothing else has to be said."""

    password = forms.CharField(
        label="Password", required=False, strip=False,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password", "spellcheck": "false"}))
    elevation_password = forms.CharField(
        label="Password su asks for", required=False, strip=False,
        widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password", "spellcheck": "false"}))

    class Meta:
        model = Account
        fields = ["kind", "name", "username", "domain", "key_file", "elevation", "elevation_user"]
        widgets = {
            "kind": forms.RadioSelect,
            "elevation": forms.RadioSelect,
            "name": forms.TextInput(attrs={"placeholder": "Linux scan account"}),
            "username": forms.TextInput(attrs={"placeholder": "svc_scan", "spellcheck": "false", "autocomplete": "off"}),
            "domain": forms.TextInput(attrs={"placeholder": "CORP", "spellcheck": "false"}),
            "key_file": forms.TextInput(attrs={"placeholder": "/etc/rmfready/ca/scan-key (a file put in certs/ beside deploy.sh)", "spellcheck": "false"}),
            "elevation_user": forms.TextInput(attrs={"placeholder": "admin_ops", "spellcheck": "false", "autocomplete": "off"}),
        }

    field_order = ["kind", "name", "username", "password", "elevation", "elevation_user", "elevation_password", "domain", "key_file"]
    advanced = ("domain", "key_file")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["kind"].choices = Account.Kind.choices            # no empty choice: one of the three is always meant
        self.fields["elevation"].choices = Account.Elevation.choices  # (5.7) sudo, unless somebody chooses otherwise
        self.fields["elevation"].required = False
        self.fields["name"].required = False                          # left empty, it is named after its user name
        self.fields["password"].help_text = "Leave empty to keep the one that is stored." if self.instance.pk and self.instance.secret else ""
        self.fields["elevation_password"].help_text = ("Leave empty to keep the one that is stored." if self.instance.pk and self.instance.elevation_secret
                                                       else "Root's password for su -; the other account's for su, then sudo.")

    @property
    def main_fields(self):
        return [self[name] for name in self.field_order if name not in self.advanced and not name.startswith("elevation")]

    @property
    def advanced_fields(self):
        return [self[name] for name in self.advanced]

    @property
    def advanced_open(self) -> bool:
        return bool(self.instance.domain or self.instance.key_file or any(self[name].errors for name in self.advanced))

    def clean_key_file(self):
        path = (self.cleaned_data.get("key_file") or "").strip().strip('"')
        if path and not os.path.isfile(path):
            raise forms.ValidationError("There is no such file on this computer.")
        return path

    def clean_elevation_user(self):
        return (self.cleaned_data.get("elevation_user") or "").strip()

    def clean(self):
        data = super().clean()
        kind = data.get("kind") or Account.Kind.BOTH
        has_password = bool(data.get("password")) or bool(self.instance.pk and self.instance.secret)
        if not has_password and (kind == Account.Kind.WINDOWS or not data.get("key_file")):
            self.add_error("password", "A password is needed.")                # (a key stands in for it on Linux hosts only)
        if kind == Account.Kind.WINDOWS and data.get("key_file"):
            self.add_error("key_file", "A key is for Linux hosts: Windows hosts are logged in to with the password.")
        if kind != Account.Kind.WINDOWS and data.get("username") and not usable_name(data["username"]):
            self.add_error("username", "For Linux hosts a user name is letters, digits and . _ - @ \\ $ + only.")
        elevation = data.get("elevation") or (self.instance.elevation if self.instance.pk else Account.Elevation.SUDO)
        data["elevation"] = elevation
        if elevation in (Account.Elevation.SU, Account.Elevation.SU_SUDO):
            kept = bool(self.instance.pk and self.instance.elevation_secret and self.instance.elevation in (Account.Elevation.SU, Account.Elevation.SU_SUDO))
            if not data.get("elevation_password") and not kept:
                self.add_error("elevation_password", "su asks for a password: give it here.")
        if elevation == Account.Elevation.SU_SUDO:
            who = data.get("elevation_user") or ""
            if not who:
                self.add_error("elevation_user", "Name the account su changes to.")
            elif not SU_NAME.match(who):
                self.add_error("elevation_user", "A Linux account name: lower-case letters, digits and . _ - only.")
        else:
            data["elevation_user"] = ""
        name = " ".join((data.get("name") or "").split())
        if not name and data.get("username"):
            name = unused_name(f"{data['username']} ({Account.Kind(kind).label})", self.instance.pk)
        elif name and Account.objects.filter(name__iexact=name).exclude(pk=self.instance.pk).exists():
            self.add_error("name", "There is already a credential of that name.")
        data["name"] = name[:80]
        return data

    def _post_clean(self):
        # the name worked out in clean() is the one the model is checked and saved with
        if "name" in self.cleaned_data:
            self.instance.name = self.cleaned_data["name"]
        super()._post_clean()

    def save(self, commit=True):
        from django.utils import timezone

        from core import secrets

        before = (self.instance.elevation, self.instance.elevation_user) if self.instance.pk else None
        account = super().save(commit=False)
        account.name = self.cleaned_data.get("name") or account.name
        new = self.cleaned_data.get("password")
        changed_login = bool(new) or "username" in self.changed_data or "key_file" in self.changed_data or "domain" in self.changed_data
        if new:
            account.secret = secrets.protect(new)
        if changed_login:
            # somebody has looked at it: the count of refusals starts again
            account.failures, account.stopped = 0, ""
            account.secret_changed_at = timezone.now()
        root_password = self.cleaned_data.get("elevation_password")
        if account.elevation not in (Account.Elevation.SU, Account.Elevation.SU_SUDO):
            account.elevation_secret = ""                              # su is not used: no password of another account is kept
        elif root_password:
            account.elevation_secret = secrets.protect(root_password)
        if root_password or before != (account.elevation, account.elevation_user):
            # a refusal by sudo or su on a host stands until how root is reached, or its password, has changed
            account.elevation_changed_at = timezone.now()
        account.updated_at = timezone.now()
        if commit:
            account.save()
        return account


def unused_name(wanted: str, own_pk=None) -> str:
    """A credential name nobody has yet: the one asked for, or that with a number after it."""
    wanted = wanted[:74]
    name, number = wanted, 2
    while Account.objects.filter(name__iexact=name).exclude(pk=own_pk).exists():
        name, number = f"{wanted} {number}", number + 1
    return name


class HostListForm(forms.ModelForm):
    """A host list: typed in, or loaded from a file (a plain list, a CSV, an Ansible inventory)."""

    file = forms.FileField(label="Host file", required=False,
                           help_text="A plain list, a CSV with a host or IP column, or an Ansible inventory (.ini or .yml). Its hosts are added to the box below.")

    class Meta:
        model = HostList
        fields = ["name", "hosts"]
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "Enclave servers"}),
            "hosts": forms.Textarea(attrs={"rows": 10, "placeholder": "10.1.2.0/24\n10.1.3.10-40\nws01.example.mil", "spellcheck": "false", "class": "mono"}),
        }
        labels = {"hosts": "Hosts"}

    field_order = ["name", "file", "hosts"]

    def __init__(self, *args, system=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.system = system or getattr(self.instance, "system", None)
        self.fields["name"].required = False                          # left empty, a list is named after its file

    def clean(self):
        data = super().clean()
        upload = data.get("file")
        text = (data.get("hosts") or "").strip()
        if upload is not None:
            if upload.size > MAX_HOST_FILE:
                self.add_error("file", "That file is larger than 2 MB: a host file is a list of hosts.")
                return data
            found = read_host_file(upload.read().decode("utf-8-sig", "replace"), upload.name)
            if not found:
                self.add_error("file", "No host was found in that file.")
                return data
            text = "\n".join(([text] if text else []) + found)
            self.filename = upload.name[:255]
        targets_found, problems = parse(text)
        if problems:
            self.add_error("hosts", problems[:5])
        elif not targets_found:
            self.add_error("hosts", "List the hosts, or choose a host file.")
        name = " ".join((data.get("name") or "").split())
        if not name and upload is not None:
            name = os.path.splitext(os.path.basename(upload.name))[0][:120]
        if not name:
            self.add_error("name", "Give the list a name.")
        elif self.system is not None and HostList.objects.filter(system=self.system, name__iexact=name).exclude(pk=self.instance.pk).exists():
            self.add_error("name", "This ATO already has a host list of that name.")
        data["name"], data["hosts"], self.found = name, text, len(targets_found)
        return data

    def _post_clean(self):
        if "name" in self.cleaned_data:
            self.instance.name = self.cleaned_data["name"]
        super()._post_clean()

    def save(self, commit=True):
        from django.utils import timezone

        kept = super().save(commit=False)
        if self.system is not None:
            kept.system = self.system
        kept.name, kept.hosts, kept.count = self.cleaned_data["name"], self.cleaned_data["hosts"], getattr(self, "found", 0)
        kept.filename = getattr(self, "filename", kept.filename)
        kept.updated_at = timezone.now()
        if commit:
            kept.save()
        return kept


class ScopeForm(forms.ModelForm):
    """A scan: a name, its targets, the credentials added to it, and when it runs. The rest is under Advanced.

    A credential can be made right here (the three "new credential" fields), and a host file can be loaded right here:
    both are kept (under Credentials and Host lists) and added to the scan in the same step."""

    new_kind = forms.ChoiceField(label="For", choices=Account.Kind.choices, required=False, initial=Account.Kind.LINUX)
    new_username = forms.CharField(label="User name", required=False, max_length=150,
                                   widget=forms.TextInput(attrs={"spellcheck": "false", "autocomplete": "off", "placeholder": "svc_scan"}))
    new_password = forms.CharField(label="Password", required=False, strip=False,
                                   widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password", "spellcheck": "false"}))
    # (5.7) how the new credential reaches root on a Linux host: sudo unless somebody says otherwise
    new_elevation = forms.ChoiceField(label="Run as root with", choices=Account.Elevation.choices, required=False, initial=Account.Elevation.SUDO)
    new_elevation_user = forms.CharField(label="Account to su to", required=False, max_length=32,
                                         widget=forms.TextInput(attrs={"spellcheck": "false", "autocomplete": "off", "placeholder": "admin_ops"}))
    new_elevation_password = forms.CharField(label="Password su asks for", required=False, strip=False,
                                             widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password", "spellcheck": "false"}))
    host_file = forms.FileField(label="Add a host file", required=False,
                                help_text="A plain list, a CSV with a host or IP column, or an Ansible inventory. It is kept as a host list.")

    class Meta:
        model = Scope
        fields = ["name", "targets", "hosts", "host_lists", "exclude", "credentials", "schedule", "software", "hardware", "security", "directory", "directory_server", "store_apps", "user_installs",
                  "windows_ssh", "ssh_port", "timeout"]
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "Weekly inventory"}),
            "hosts": forms.Textarea(attrs={"rows": 4, "placeholder": "10.1.2.0/24\n10.1.3.10-40\nws01.example.mil", "spellcheck": "false"}),
            "exclude": forms.Textarea(attrs={"rows": 2, "placeholder": "10.1.2.1, printer01", "spellcheck": "false"}),
            "host_lists": forms.CheckboxSelectMultiple,
            "credentials": forms.CheckboxSelectMultiple,
            "timeout": forms.NumberInput(attrs={"min": 3, "max": 300}),
        }

    advanced = ("exclude", "software", "hardware", "security", "directory", "directory_server", "store_apps", "user_installs", "windows_ssh", "ssh_port", "timeout")

    def __init__(self, *args, system=None, **kwargs):
        super().__init__(*args, **kwargs)
        from . import options

        self.system = system or getattr(self.instance, "system", None)
        self.fields["host_lists"].queryset = HostList.objects.filter(system=self.system) if self.system is not None else HostList.objects.none()
        self.fields["credentials"].queryset = Account.objects.all()
        self.fields["timeout"].widget.attrs["placeholder"] = str(options.current().timeout)
        self.fields["timeout"].help_text = "How long a host gets to answer. Empty: the one set under Settings."
        self.fields["windows_ssh"].required = False       # a form that leaves it out (an older page, a script) means the way a scan is made by default

    @property
    def advanced_fields(self):
        return [self[name] for name in self.advanced]

    @property
    def advanced_open(self) -> bool:
        return getattr(self, "open_advanced", False) or any(self[name].errors for name in self.advanced)

    def clean_name(self):
        name = " ".join((self.cleaned_data.get("name") or "").split())
        if self.system is not None and Scope.objects.filter(system=self.system, name__iexact=name).exclude(pk=self.instance.pk).exists():
            raise forms.ValidationError("This ATO already has a scan of that name.")
        return name

    def _hosts(self, field: str) -> str:
        text = self.cleaned_data.get(field) or ""
        _found, problems = parse(text)
        if problems:
            raise forms.ValidationError(problems[:5])
        return text.strip()

    def clean_hosts(self):
        return self._hosts("hosts")

    def clean_windows_ssh(self):
        return self.cleaned_data.get("windows_ssh") or Scope.WindowsSsh.FALLBACK

    def clean_ssh_port(self):
        port = self.cleaned_data.get("ssh_port") or 22
        if not 1 <= port <= 65535:
            raise forms.ValidationError("A port is a number from 1 to 65535.")
        return port

    def clean_timeout(self):
        from . import options

        value = self.cleaned_data.get("timeout")
        if value in (None, ""):
            return None
        low, high = options.TIMEOUT_RANGE
        if not low <= value <= high:
            raise forms.ValidationError(f"From {low} to {high} seconds.")
        return value

    def clean_exclude(self):
        return self._hosts("exclude")

    def clean(self):
        data = super().clean()
        kind = data.get("targets")
        upload = data.get("host_file")
        self.new_list = None
        if upload is not None:
            if upload.size > MAX_HOST_FILE:
                self.add_error("host_file", "That file is larger than 2 MB: a host file is a list of hosts.")
            else:
                found = read_host_file(upload.read().decode("utf-8-sig", "replace"), upload.name)
                counted, problems = parse("\n".join(found))
                if not found or not counted:
                    self.add_error("host_file", "No host was found in that file.")
                elif problems:
                    self.add_error("host_file", problems[:3])
                else:
                    self.new_list = {"filename": upload.name[:255], "hosts": "\n".join(found), "count": len(counted)}
                    if kind in (Scope.Targets.ASSETS, Scope.Targets.HOSTS):
                        # a file was added to a scan of something else: it becomes a scan of both
                        kind = data["targets"] = Scope.Targets.MIXED
        typed = bool((data.get("hosts") or "").strip())
        lists = bool(data.get("host_lists")) or self.new_list is not None
        if kind == Scope.Targets.HOSTS and not typed and "hosts" not in self.errors:
            self.add_error("hosts", "List the hosts to scan.")
        if kind == Scope.Targets.LISTS and not lists and "host_file" not in self.errors:
            self.add_error("host_lists", "Select a host list, or add a host file.")
        if not data.get("software") and not data.get("hardware") and not data.get("security") and not data.get("directory"):
            self.add_error("software", "Select what to read: the installed software, the hardware, the security settings, Active Directory users, or all of them.")
        user, password = (data.get("new_username") or "").strip(), data.get("new_password") or ""
        if password and not user:
            self.add_error("new_username", "Give the user name the password belongs to.")
        elif user and not password:
            self.add_error("new_password", "A password is needed.")
        data["new_username"] = user
        elevation = data.get("new_elevation") or Account.Elevation.SUDO
        data["new_elevation"] = elevation
        if user and elevation in (Account.Elevation.SU, Account.Elevation.SU_SUDO) and not data.get("new_elevation_password"):
            self.add_error("new_elevation_password", "su asks for a password: give it here.")
        if user and elevation == Account.Elevation.SU_SUDO:
            who = (data.get("new_elevation_user") or "").strip()
            if not SU_NAME.match(who):
                self.add_error("new_elevation_user", "Name the account su changes to (a Linux account name).")
            data["new_elevation_user"] = who
        return data

    def save(self, commit=True):
        from django.utils import timezone

        from core import secrets

        scope = super().save(commit=False)
        if self.system is not None:
            scope.system = self.system
        if scope.period is None:
            scope.next_run_at = None
        elif scope.next_run_at is None or "schedule" in self.changed_data:
            scope.next_run_at = timezone.now() + scope.period       # never at once: saving a form does not log in to hosts
        if not commit:
            return scope
        scope.save()
        self.save_m2m()
        data = self.cleaned_data
        self.made_credential = self.made_list = None
        if data.get("new_username") and data.get("new_password"):
            kind = data.get("new_kind") or Account.Kind.BOTH
            elevation = data.get("new_elevation") or Account.Elevation.SUDO
            su = elevation in (Account.Elevation.SU, Account.Elevation.SU_SUDO)
            self.made_credential = Account.objects.create(
                name=unused_name(f"{data['new_username']} ({Account.Kind(kind).label})"), username=data["new_username"], kind=kind,
                secret=secrets.protect(data["new_password"]), secret_changed_at=timezone.now(), elevation=elevation,
                elevation_user=data.get("new_elevation_user", "") if elevation == Account.Elevation.SU_SUDO else "",
                elevation_secret=secrets.protect(data["new_elevation_password"]) if su and data.get("new_elevation_password") else "",
                elevation_changed_at=timezone.now())
            scope.credentials.add(self.made_credential)
        if self.new_list:
            base = os.path.splitext(os.path.basename(self.new_list["filename"]))[0][:110] or "Host file"
            name, number = base, 2
            while HostList.objects.filter(system=scope.system, name__iexact=name).exists():
                name, number = f"{base} {number}", number + 1
            self.made_list = HostList.objects.create(system=scope.system, name=name, **self.new_list)
            scope.host_lists.add(self.made_list)
        return scope


class RepositoryForm(forms.ModelForm):
    """A repository the hosts' packages are held against (collect/repos.py)."""

    class Meta:
        model = Repository
        fields = ["name", "source", "ca_file", "client_cert", "client_key", "enabled"]
        widgets = {
            "name": forms.TextInput(attrs={"placeholder": "RHEL 9 BaseOS"}),
            "source": forms.TextInput(attrs={"placeholder": "https://foreman.example.mil/pulp/content/ORG/Library/content/dist/rhel9/9/x86_64/baseos/os/", "spellcheck": "false", "autocomplete": "off"}),
            "ca_file": forms.TextInput(attrs={"placeholder": "/etc/rmfready/ca/katello-server-ca.pem", "spellcheck": "false"}),
            "client_cert": forms.TextInput(attrs={"spellcheck": "false"}),
            "client_key": forms.TextInput(attrs={"spellcheck": "false"}),
        }

    def clean_source(self):
        from . import repos

        value = (self.cleaned_data.get("source") or "").strip().strip('"')
        try:
            repos.tool_source(value)
        except repos.RepoProblem as exc:
            raise forms.ValidationError(str(exc))
        return value

    def _file(self, name: str) -> str:
        path = (self.cleaned_data.get(name) or "").strip().strip('"')
        if path and not os.path.isfile(path):
            raise forms.ValidationError("There is no such file on this computer.")
        return path

    def clean_ca_file(self):
        return self._file("ca_file")

    def clean_client_cert(self):
        return self._file("client_cert")

    def clean_client_key(self):
        return self._file("client_key")

    def clean(self):
        from . import repos

        data = super().clean()
        source = data.get("source") or ""
        if source and not repos.is_address(source):
            for name in ("ca_file", "client_cert", "client_key"):
                if data.get(name):
                    self.add_error(name, "Certificates are for an https address: a folder or file is simply read.")
        elif source.lower().startswith("http://") and (data.get("client_cert") or data.get("ca_file")):
            self.add_error("source", "Certificates are used with https only: this address is plain http.")
        if data.get("client_key") and not data.get("client_cert"):
            self.add_error("client_cert", "A key belongs to a client certificate: name that too.")
        return data
