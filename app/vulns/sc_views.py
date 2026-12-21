"""Tenable.sc: its active scans and their results, which of them are pulled, and which ATO each goes to.

The pages belong to the installation, not to an ATO: results are pulled and held with no ATO on file at all, and are
applied to one when it exists (vulns/tenable.py says how).
"""
from __future__ import annotations

from django import forms
from django.contrib import messages
from django.db.models import Count, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from core.audit import audit
from core.models import System
from core.permissions import require_role
from core.util import paginate, safe_next

from . import scsplunk, tenable
from .models import ScApplied, ScConnection, ScRepository, ScResult, ScRoute, ScScan

EVERY = [(0, "Only when asked"), (1, "Every hour"), (6, "Every 6 hours"), (24, "Every day"), (168, "Every week")]


class ScConnectionForm(forms.ModelForm):
    """The Tenable.sc to pull from: its address and a pair of API keys. The secret key is typed, stored protected, and
    never shown again."""

    secret_key = forms.CharField(label="Secret key", required=False, strip=True,
                                 widget=forms.PasswordInput(render_value=False, attrs={"autocomplete": "new-password", "spellcheck": "false"}))
    every_hours = forms.TypedChoiceField(label="Look for new results", choices=EVERY, coerce=int, initial=0, required=False,
                                         help_text="When it looks, the newest result of every scan that is followed is pulled, and applied to the ATOs it goes to.")

    class Meta:
        model = ScConnection
        fields = ["base_url", "access_key", "every_hours", "name", "ca_file", "timeout", "days_back", "enabled"]
        widgets = {
            "base_url": forms.TextInput(attrs={"placeholder": "acas.example.mil", "spellcheck": "false", "autocomplete": "off"}),
            "access_key": forms.TextInput(attrs={"spellcheck": "false", "autocomplete": "off"}),
            "name": forms.TextInput(attrs={"placeholder": "Tenable.sc"}),
            "ca_file": forms.TextInput(attrs={"placeholder": "/etc/rmfready/ca/enclave-ca.pem", "spellcheck": "false"}),
        }
        labels = {"base_url": "Tenable.sc address", "enabled": "Pull from it", "timeout": "Give up after (seconds)",
                  "name": "Name", "days_back": "List the results of the last (days)"}
        help_texts = {
            "base_url": "The address of its web page: the server's name or IP address.",
            "access_key": "In Tenable.sc: your user name at the top right, API Keys, Generate. An administrator allows API keys once, under System, Configuration, Security.",
            "ca_file": "The authority that issued the server's certificate (PEM), when it is not a public one: put the file in certs/ beside deploy.sh, where the containers see it as /etc/rmfready/ca/.",
            "enabled": "Clear to stop looking for new results by itself.", "name": "", "days_back": "",
        }

    field_order = ["base_url", "access_key", "secret_key", "every_hours", "name", "ca_file", "timeout", "days_back", "enabled"]
    advanced = ("name", "ca_file", "timeout", "days_back", "enabled")

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name in ("name", "timeout", "days_back"):
            self.fields[name].required = False                      # each has a value of its own when none is given
        self.fields["secret_key"].help_text = "Leave empty to keep the one that is stored." if self.instance.pk and self.instance.secret else ""

    @property
    def main_fields(self):
        return [self[name] for name in self.field_order if name not in self.advanced]

    @property
    def advanced_fields(self):
        return [self[name] for name in self.advanced]

    @property
    def advanced_open(self) -> bool:
        return bool(self.instance.pk and self.instance.ca_file) or any(self[name].errors for name in self.advanced)

    def clean_base_url(self):
        try:
            return tenable.clean_url(self.cleaned_data["base_url"])
        except tenable.TenableError as exc:
            raise forms.ValidationError(str(exc)) from exc

    def clean_access_key(self):
        return (self.cleaned_data.get("access_key") or "").strip()

    def clean_timeout(self):
        return max(5, min(self.cleaned_data.get("timeout") or 60, 600))

    def clean_days_back(self):
        return max(1, min(self.cleaned_data.get("days_back") or 30, 365))

    def clean_every_hours(self):
        return self.cleaned_data.get("every_hours") or 0

    def clean_ca_file(self):
        import os

        path = (self.cleaned_data.get("ca_file") or "").strip().strip('"')
        if path and not os.path.isfile(path):
            raise forms.ValidationError("There is no such file on this computer.")
        return path

    def clean(self):
        data = super().clean()
        if not data.get("access_key"):
            self.add_error("access_key", "The access key is needed.")
        if not data.get("secret_key") and not (self.instance.pk and self.instance.secret):
            self.add_error("secret_key", "The secret key is needed.")
        data["name"] = " ".join((data.get("name") or "").split())[:120] or "Tenable.sc"
        return data

    def save(self, commit=True):
        from core import secrets

        connection = super().save(commit=False)
        connection.name = self.cleaned_data["name"]
        if self.cleaned_data.get("secret_key"):
            connection.secret = secrets.protect(self.cleaned_data["secret_key"])
        if commit:
            connection.save()
        return connection


def _connection() -> ScConnection | None:
    return ScConnection.objects.order_by("id").first()


def _say_listing(request, connection, listed: dict, followed: dict | None = None) -> None:
    if not listed["ok"]:
        messages.error(request, f"{connection.name} could not be read: {listed['error']}")
        return
    text = f"{connection.message}. {listed['scans']} active scan{'s' if listed['scans'] != 1 else ''} and {listed['results']} result{'s' if listed['results'] != 1 else ''} listed"
    text += f", {listed['new_results']} of them new." if listed["new_results"] else "."
    if followed and (followed["pulled"] or followed["applied"]):
        text += f" Pulled {followed['pulled']}, applied {followed['applied']}."
    messages.success(request, text)
    for problem in (followed or {}).get("failed", [])[:4]:
        messages.warning(request, problem)


@require_role("analyst")
def tenable_page(request):
    """The active scans and the scan results of Tenable.sc, what is followed, and where each result went."""
    connection = _connection()
    systems = list(System.objects.filter(is_active=True).order_by("acronym"))
    if connection is None:
        return render(request, "vulns/tenable.html", {"connection": None, "systems": systems})
    query = request.GET.get("q", "").strip()
    only = request.GET.get("scans", "")
    scans = ScScan.objects.filter(connection=connection, gone=False).prefetch_related("routes__system").annotate(route_count=Count("routes"))
    total_scans = scans.count()
    followed = scans.filter(Q(hold=True) | Q(route_count__gt=0)).count()
    if query:
        scans = scans.filter(Q(name__icontains=query) | Q(repository__icontains=query) | Q(owner__icontains=query) | Q(targets__icontains=query) |
                             Q(policy__icontains=query) | Q(description__icontains=query))
    if only == "followed":
        scans = scans.filter(Q(hold=True) | Q(route_count__gt=0))
    elif only == "free":
        scans = scans.filter(hold=False, route_count=0)
    scan_rows = []
    for scan in scans.order_by("name")[:500]:
        latest = scan.results.order_by("-finished_at", "-started_at").first()
        scan_rows.append({"scan": scan, "routes": list(scan.routes.all()), "latest": latest})

    state = request.GET.get("results", "")
    result_query = request.GET.get("rq", "").strip()
    results = ScResult.objects.filter(connection=connection).select_related("scan").prefetch_related("applied__system", "applied__job")
    counts = {"all": results.count(), "held": results.exclude(file="").filter(applied=None).count(),
              "applied": results.filter(applied__isnull=False).distinct().count(), "new": results.filter(file="").count()}
    if result_query:
        results = results.filter(Q(name__icontains=result_query) | Q(scan_name__icontains=result_query) | Q(repository__icontains=result_query) |
                                 Q(owner__icontains=result_query))
    if state == "held":
        results = results.exclude(file="").filter(applied=None)
    elif state == "applied":
        results = results.filter(applied__isnull=False).distinct()
    elif state == "new":
        results = results.filter(file="")
    scan_id = request.GET.get("scan", "")
    chosen = ScScan.objects.filter(connection=connection, pk=int(scan_id)).first() if scan_id.isdigit() else None
    if chosen is not None:
        results = results.filter(scan=chosen)
    return render(request, "vulns/tenable.html", {
        "connection": connection, "systems": systems, "scan_rows": scan_rows, "total_scans": total_scans, "followed": followed, "q": query, "only": only,
        "results": paginate(request, results, 50), "counts": counts, "state": state, "rq": result_query, "chosen": chosen,
        "info": connection.info or {},
    })


@require_role("admin")
def tenable_connection(request):
    connection = _connection()
    form = ScConnectionForm(request.POST or None, instance=connection)
    if request.method == "POST" and form.is_valid():
        saved = form.save(commit=False)
        if connection is None:
            saved.created_by = request.user.get_username()
        saved.next_run_at = None
        saved.save()
        audit(request, "tenable.connection_saved", saved.name, address=saved.base_url, every_hours=saved.every_hours,
              new_secret=bool(form.cleaned_data.get("secret_key")))
        listed = tenable.refresh(saved)
        audit(request, "tenable.listed", saved.name, ok=listed["ok"], scans=listed["scans"], results=listed["results"])
        _say_listing(request, saved, listed)
        return redirect("tenable" if listed["ok"] else "tenable_connection")
    from core import secrets

    return render(request, "vulns/tenable_connection.html", {"form": form, "connection": connection, "secret_scheme": secrets.scheme()})


@require_POST
@require_role("admin")
def tenable_connection_delete(request):
    connection = _connection()
    if connection is not None:
        import shutil

        name, results = connection.name, connection.results.exclude(file="").count()
        folder = tenable.store_dir(connection)
        connection.delete()
        shutil.rmtree(folder, ignore_errors=True)
        audit(request, "tenable.connection_deleted", name, files=results)
        messages.success(request, f"{name} was removed, with the {results} result file{'s' if results != 1 else ''} pulled from it. What was imported into the ATOs stays.")
    return redirect("tenable")


@require_POST
@require_role("analyst")
def tenable_refresh(request):
    """List what Tenable.sc has now, then pull and apply what the followed scans have that is new."""
    connection = _connection()
    if connection is None:
        return redirect("tenable")
    listed = tenable.refresh(connection)
    followed = tenable.follow_up(connection, username=request.user.get_username()) if listed["ok"] else None
    audit(request, "tenable.listed", connection.name, ok=listed["ok"], scans=listed["scans"], results=listed["results"],
          pulled=(followed or {}).get("pulled", 0), applied=(followed or {}).get("applied", 0))
    _say_listing(request, connection, listed, followed)
    return redirect("tenable")


def _back(request) -> str:
    return safe_next(request, reverse("tenable"))


def _apply_and_say(request, result: ScResult, system: System, hosts: str) -> None:
    if not result.pulled:
        pulled = tenable.pull(result)
        if not pulled["ok"]:
            messages.error(request, f"{result.name or 'The result'} could not be pulled: {pulled['error']}")
            return
    done = tenable.apply(result, system, hosts, request.user.get_username())
    audit(request, "tenable.applied", result.name or result.remote_id, system=system.acronym, ok=done["ok"], hosts=hosts[:200])
    if done["ok"]:
        messages.success(request, f"{result.name or 'The result'} is being imported into {system.acronym}" + (" (only the hosts named)." if hosts.strip() else ".")
                         + " It is listed with the imports, where it can also be undone.")
    else:
        messages.error(request, f"{result.name or 'The result'} was not applied to {system.acronym}: {done['error']}")


@require_POST
@require_role("analyst")
def tenable_route(request, pk: int):
    """Say where the results of an active scan go: an ATO (all of its hosts or some), or nowhere yet (held)."""
    scan = get_object_or_404(ScScan.objects.select_related("connection"), pk=pk)
    remove = request.POST.get("remove", "")
    if remove == "hold":
        ScScan.objects.filter(pk=scan.pk).update(hold=False)
        audit(request, "tenable.scan_released", scan.name)
        messages.success(request, f"{scan.name}: its results are no longer pulled to be held. What was pulled stays.")
        return redirect(_back(request))
    if remove.isdigit():
        route = ScRoute.objects.filter(pk=int(remove), scan=scan).select_related("system").first()
        if route is not None:
            audit(request, "tenable.route_removed", scan.name, system=route.system.acronym)
            messages.success(request, f"{scan.name} no longer goes to {route.system.acronym}. What was imported there stays.")
            route.delete()
        return redirect(_back(request))
    target = request.POST.get("system", "")
    hosts = request.POST.get("hosts", "").strip()
    if target == "hold":
        ScScan.objects.filter(pk=scan.pk).update(hold=True)
        audit(request, "tenable.scan_held", scan.name)
        result = tenable.newest_finished(scan)
        if result is not None and not result.pulled:
            pulled = tenable.pull(result)
            if pulled["ok"]:
                messages.success(request, f"{scan.name} is followed: its newest result was pulled ({pulled['hosts']} host{'s' if pulled['hosts'] != 1 else ''}) and is held "
                                          "until it is applied to an ATO.")
            else:
                messages.warning(request, f"{scan.name} is followed, but its newest result could not be pulled: {pulled['error']}")
        else:
            messages.success(request, f"{scan.name} is followed: its results are pulled and held until they are applied to an ATO.")
        return redirect(_back(request))
    system = System.objects.filter(pk=int(target), is_active=True).first() if target.isdigit() else None
    if system is None:
        messages.error(request, "Choose the ATO the scan's results go to, or hold them for an ATO that is made later.")
        return redirect(_back(request))
    problem = tenable.filter_problem(hosts)
    if problem:
        messages.error(request, problem)
        return redirect(_back(request))
    ScRoute.objects.update_or_create(scan=scan, system=system, defaults={"hosts": hosts, "created_by": request.user.get_username()})
    audit(request, "tenable.route_saved", scan.name, system=system.acronym, hosts=hosts[:200])
    result = tenable.newest_finished(scan)
    if result is None:
        messages.success(request, f"{scan.name} goes to {system.acronym} from now on. It has no finished result yet.")
    elif ScApplied.objects.filter(result=result, system=system, hosts=hosts).exists():
        messages.success(request, f"{scan.name} goes to {system.acronym}. Its newest result is already there.")
    else:
        _apply_and_say(request, result, system, hosts)
    return redirect(_back(request))


@require_POST
@require_role("analyst")
def tenable_pull(request, pk: int):
    result = get_object_or_404(ScResult.objects.select_related("connection"), pk=pk)
    pulled = tenable.pull(result)
    audit(request, "tenable.pulled", result.name or result.remote_id, ok=pulled["ok"], hosts=pulled["hosts"])
    if pulled["ok"]:
        messages.success(request, f"{result.name or 'The result'} was pulled: {pulled['hosts']} host{'s' if pulled['hosts'] != 1 else ''}. It is held until it is applied to an ATO.")
    else:
        messages.error(request, f"{result.name or 'The result'} could not be pulled: {pulled['error']}")
    return redirect(_back(request))


@require_POST
@require_role("analyst")
def tenable_apply(request, pk: int):
    result = get_object_or_404(ScResult.objects.select_related("connection"), pk=pk)
    target = request.POST.get("system", "")
    system = System.objects.filter(pk=int(target), is_active=True).first() if target.isdigit() else None
    if system is None:
        messages.error(request, "Choose the ATO to apply the result to.")
        return redirect(_back(request))
    _apply_and_say(request, result, system, request.POST.get("hosts", "").strip())
    return redirect(_back(request))


# --------------------------------------------------------------------------- #
# Tenable.sc's repositories as Splunk holds them (vulns/scsplunk.py)
# --------------------------------------------------------------------------- #
def _repo_feeds():
    from conmon.models import Feed

    return list(Feed.objects.filter(purpose=scsplunk.PURPOSE, connection__isnull=False).select_related("connection"))


@require_role("analyst")
def repositories_page(request):
    """The repositories Splunk holds records of, and which ATO each is: chosen by its name, by a person, or not yet."""
    from conmon.models import Connection

    repos = list(ScRepository.objects.filter(gone=False).select_related("system", "job", "connection"))
    order = {"waiting": 0, "held": 1, "assigned": 2}
    repos.sort(key=lambda repo: (order[repo.state], repo.name.lower()))
    feeds = _repo_feeds()
    return render(request, "vulns/repositories.html", {
        "repos": repos, "systems": list(System.objects.filter(is_active=True).order_by("acronym")), "options": scsplunk.options(),
        "waiting": sum(1 for repo in repos if repo.state == "waiting"), "held": sum(1 for repo in repos if repo.state == "held"),
        "assigned": sum(1 for repo in repos if repo.state == "assigned"), "hosts": sum(repo.hosts for repo in repos),
        "feed": feeds[0] if feeds else None, "splunk": Connection.objects.order_by("id").first(), "sc_api": ScConnection.objects.exists(),
    })


@require_POST
@require_role("analyst")
def repositories_look(request):
    """Ask Splunk for the repositories now, and import what is new of those that have an ATO."""
    from conmon import sync
    from conmon.models import Connection

    connections = list(Connection.objects.filter(enabled=True))
    if not connections:
        messages.error(request, "There is no Splunk connection to ask: make one under Monitoring, Splunk connection.")
        return redirect("tenable_repositories")
    for connection in connections:
        feed = connection.feeds.filter(purpose=scsplunk.PURPOSE).first()
        if feed is None:
            outcome = sync.connect(connection)             # made by an older version: it gets this feed, and the others, now
            if not outcome["ok"]:
                messages.error(request, f"{connection.name} could not be read: {outcome['error']}")
                continue
            feed = connection.feeds.filter(purpose=scsplunk.PURPOSE).first()
            feed.refresh_from_db()
            told = {"status": feed.last_status, "message": feed.last_message}
        else:
            told = sync.run(feed)
        audit(request, "tenable.repositories_listed", connection.name, status=told["status"])
        (messages.success if told["status"] == "ok" else messages.error)(request, f"{connection.name}: {told['message']}")
    return redirect("tenable_repositories")


def _queue_and_say(request, repo: ScRepository) -> None:
    done = scsplunk.pull(repo, request.user.get_username())
    if done["ok"]:
        messages.success(request, f"{repo.name} goes to {repo.system.acronym}: its findings are being asked of Splunk and imported. The import is listed under Import, "
                                  "where it can also be undone.")
    else:
        messages.error(request, done["error"])


@require_POST
@require_role("analyst")
def repository_assign(request, pk: int):
    """Say which ATO a repository is: one that exists, one made here and now, none yet (held), or take the answer back."""
    repo = get_object_or_404(ScRepository.objects.select_related("connection", "system"), pk=pk)
    target = request.POST.get("system", "")
    if target == "hold":
        ScRepository.objects.filter(pk=repo.pk).update(hold=True, system=None, matched=False)
        audit(request, "tenable.repository_held", repo.name)
        messages.success(request, f"{repo.name} is held: nothing of it is imported until it is given an ATO.")
        return redirect("tenable_repositories")
    if target == "none":
        ScRepository.objects.filter(pk=repo.pk).update(hold=False, system=None, matched=False)
        audit(request, "tenable.repository_released", repo.name)
        messages.success(request, f"{repo.name} has no ATO again. What was imported of it stays where it is.")
        return redirect("tenable_repositories")
    if target == "new":
        from core import undo
        from core.scope import select

        acronym = "".join(request.POST.get("acronym", "").split())[:40]
        name = " ".join(request.POST.get("name", "").split())[:160] or acronym
        system = System(acronym=acronym, name=name)
        try:
            system.full_clean()
        except Exception as exc:  # noqa: BLE001 - what the model says of the two names is what the person is told
            said = "; ".join(f"{field}: {' '.join(errors)}" for field, errors in getattr(exc, "message_dict", {"": [str(exc)]}).items())
            messages.error(request, f"The ATO was not made ({said}). Give it a short name of letters and digits that no ATO has yet.")
            return redirect("tenable_repositories")
        system.save()
        undo.record_created_system(request, system, f"Created ATO {system.acronym}")
        audit(request, "ato.created", system.acronym, revision=system.revision, baseline=system.baseline, for_repository=repo.name)
        select(request, system)
        messages.info(request, f"ATO {system.acronym} was made with the NIST Moderate control set of Revision 5: change that under All ATOs if it is another.")
    else:
        system = System.objects.filter(pk=int(target), is_active=True).first() if target.isdigit() else None
        if system is None:
            messages.error(request, "Choose the ATO this repository is, make a new one, or hold it.")
            return redirect("tenable_repositories")
    changed = repo.system_id != system.pk
    ScRepository.objects.filter(pk=repo.pk).update(system=system, hold=False, matched=False, **({"pulled_event_at": None} if changed else {}))
    repo.system, repo.hold = system, False
    audit(request, "tenable.repository_assigned", repo.name, system=system.acronym)
    _queue_and_say(request, repo)
    return redirect("tenable_repositories")


@require_POST
@require_role("analyst")
def repository_pull(request, pk: int):
    repo = get_object_or_404(ScRepository.objects.select_related("connection", "system"), pk=pk)
    if repo.system_id is None:
        messages.error(request, f"{repo.name} has no ATO yet: choose one first.")
    else:
        audit(request, "tenable.repository_pulled", repo.name, system=repo.system.acronym)
        _queue_and_say(request, repo)
    return redirect("tenable_repositories")


@require_POST
@require_role("admin")
def repositories_options(request):
    """Which index holds Tenable.sc's records, and how many days of it are looked at."""
    kept, problem = scsplunk.save_options(request.POST.get("index", ""), request.POST.get("days", ""))
    if problem:
        messages.error(request, problem)
        return redirect("tenable_repositories")
    for feed in _repo_feeds():
        feed.source, feed.earliest = scsplunk.list_search(kept["index"]), f"-{kept['days']}d"
        feed.save(update_fields=["source", "earliest"])
    audit(request, "tenable.repositories_options", kept["index"], days=kept["days"])
    messages.success(request, f"Index {kept['index']}, the last {kept['days']} days. Look now to list its repositories.")
    return redirect("tenable_repositories")

