from __future__ import annotations

from django.conf import settings
from django.utils.functional import SimpleLazyObject

from .permissions import abilities, has_role

def classification_banner() -> dict | None:
    """The marking shown at the top and bottom of every page (core/banners.py: Administration, or the configuration file)."""
    from . import banners

    try:
        now = banners.current()
    except Exception:  # the database is not there yet (first start): nothing to show is better than no page
        return None
    text = now["classification"]
    if not text:
        return None
    bg, fg = banners.marking_colors(text, now["color"])
    return {"text": text, "bg": bg, "fg": fg}


# --------------------------------------------------------------------------- #
# The navigation (5.9)
# --------------------------------------------------------------------------- #
# One sidebar for every role: a few groups, each a short list of entries. An entry is one line in the sidebar and opens
# its first page; its other pages are tabs along the top of the page. Nothing is nested deeper than that, and nothing
# is a copy of another page for another role: a page shows each person the actions their role allows.
#
# An entry or a page is
#   name      the URL it opens (a URL name without arguments)
#   label     what it is called
#   icon      (an entry) the icon in the sidebar
#   match     other URL names that belong to it (a rule's page belongs to "Findings")
#   starts    ... and every URL name that begins like this
#   find      more words the search box finds it by (core/find.py)
#   role      the least role that may open it
#   needs     shown only once this connection exists: "splunk" (or a monitoring feed), "epo" or "tenable" (`connected`)
#
# Administration is the last group. It is reached from the profile menu, and while one of its pages is open the sidebar
# shows its entries instead of the others.
NAV = [
    {"key": "program", "title": "Program", "items": [
        {"name": "home", "label": "Overview", "icon": "gauge",
         "find": "overview dashboard score grade posture rating to do next authorization atd",
         "pages": [
             {"name": "overview", "label": "Score", "find": "dashboard score rating posture areas trend grade"},
             {"name": "home", "label": "To do", "find": "home readiness what to do next summary"},
         ]},
        {"name": "readiness", "label": "Inspection checklist", "icon": "clipboard-check",
         "find": "inspection readiness checklist management review self-inspection it cpso answer concur sign off export",
         "match": ("readiness_answer", "readiness_assess", "readiness_sign", "readiness_export")},
        {"name": "deployments", "label": "New systems", "icon": "boxes",
         "find": "new system certification deployment onboarding new infrastructure checklist approvals",
         "pages": [
             {"name": "deployments", "label": "Certifications", "starts": ("deployment_",),
              "find": "deployments certify checklists stig ckl scan secure boot encryption evidence"},
             {"name": "deployment_approvals", "label": "Approvals", "starts": ("deployment_approval", "deployment_authorize", "deployment_return"),
              "find": "approve authorize decision history"},
         ]},
    ]},
    {"key": "inventory", "title": "Inventory", "items": [
        {"name": "assets", "label": "Systems", "icon": "server",
         "find": "systems inventory assets hosts endpoints servers baseline",
         "pages": [
             {"name": "assets", "label": "Systems", "match": ("asset_detail", "asset_edit"), "find": "assets hosts endpoints inventory pending"},
             {"name": "hardware", "label": "Hardware", "find": "hardware manufacturer model serial secure boot firmware uefi bios"},
             {"name": "hardware_security", "label": "Protection",
              "find": "security settings disk encryption bitlocker luks bios password grub epo agent time ntp log forwarding firewall"},
             {"name": "software", "label": "Software", "match": ("collect_sources",),
              "find": "software titles versions unapproved package sources repository rpm signing key"},
             {"name": "containers", "label": "Containers", "find": "containers container names podman docker"},
             {"name": "validation", "label": "Health", "match": ("validation_scan", "validation_sign"),
              "find": "system health validation status protection cat i antivirus approved"},
             {"name": "verification", "label": "Approved versions", "starts": ("verification",),
              "find": "system verification versions firmware ccb approved baseline nessus trellix splunk"},
             {"name": "deltas", "label": "Compare", "starts": ("deltas",), "find": "deltas compare team list hardware software csv differences history"},
             {"name": "epo", "label": "Trellix ePO", "needs": "epo", "match": ("epo_read", "epo_firewall"), "find": "trellix epo mcafee agent endpoint host firewall"},
         ]},
        {"name": "topology", "label": "Network", "icon": "network",
         "find": "network map topology enclave subnets ports ppsm devices",
         "pages": [
             {"name": "topology", "label": "Map", "starts": ("topology",), "find": "diagram enclave mesh switches firewalls boundary routes"},
             {"name": "validation_subnets", "label": "Subnets", "starts": ("validation_subnet",), "find": "subnet cidr vlan zone"},
             {"name": "ports", "label": "Ports", "role": "analyst", "find": "ppsm comparison registration unregistered protocols services"},
             {"name": "ports_open", "label": "Open ports", "role": "analyst", "starts": ("ports_scan",), "find": "open ports listening nmap xml"},
             {"name": "ports_ppsm", "label": "PPSM", "role": "analyst", "starts": ("ports_ppsm",), "find": "ppsm registered ports protocols services upload"},
             {"name": "network_evidence", "label": "Device files", "starts": ("network", "discovery"),
              "find": "network evidence show tech-support cisco juniper palo alto fortinet configuration nmap discovery cdp lldp arp unknown rogue"},
         ]},
        {"name": "directory_users", "label": "Users", "icon": "users",
         "find": "users accounts active directory ad ldap last logon inactive dormant privileged groups group policy gpo local accounts",
         "pages": [
             {"name": "directory_users", "label": "Accounts", "match": ("directory_account", "directory_window", "directory_scope", "directory_read")},
             {"name": "directory_review", "label": "To review", "find": "inactive never logged on privileged password never expires stale"},
             {"name": "directory_groups", "label": "Groups", "find": "members privileged domain admins wheel sudo administrators"},
             {"name": "directory_gpo", "label": "Group Policy", "find": "gpo linked enforced applied gpresult"},
         ]},
    ]},
    {"key": "compliance", "title": "Compliance", "items": [
        {"name": "stigs", "label": "STIGs", "icon": "list-checks", "find": "stig checklists ckl cklb compliance findings library benchmarks",
         "pages": [
             {"name": "stigs", "label": "Summary", "find": "stig compliance by stig"},
             {"name": "cat1", "label": "CAT I", "find": "cat 1 cat i open rules"},
             {"name": "stig_findings", "label": "Findings", "match": ("stig_rule",), "find": "open rules vuln id"},
             {"name": "stig_checklists", "label": "Checklists", "match": ("stig_checklists_export", "stig_checklist_export"), "find": "ckl cklb stig viewer export"},
             {"name": "stig_library", "label": "Library", "match": ("stig_benchmark",), "find": "benchmarks disa srg quarterly cci mapping"},
         ]},
        {"name": "vulns", "label": "Vulnerabilities", "icon": "bug", "find": "vulnerabilities nessus acas tenable plugins cve critical high whitelist",
         "pages": [
             {"name": "vulns", "label": "Summary", "find": "vulnerability posture"},
             {"name": "critical_vulns", "label": "Critical & high", "find": "critical high kev known exploited overdue deadline"},
             {"name": "vuln_findings", "label": "Findings", "match": ("vuln_plugin",), "find": "plugins cve"},
             {"name": "vuln_scans", "label": "Scan files", "find": "nessus files acas scans imported"},
             {"name": "vuln_hosts", "label": "Hosts", "find": "whitelist operating systems hosts"},
             {"name": "tenable", "label": "Tenable.sc", "needs": "tenable", "role": "analyst", "starts": ("tenable_",),
              "find": "tenable security center acas api repositories"},
         ]},
        {"name": "controls", "label": "Controls", "icon": "shield-check", "find": "security controls 800-53 nist families assessment sca capabilities",
         "pages": [
             {"name": "controls", "label": "Controls", "match": ("control_detail", "control_assess"), "find": "status satisfied families wall assess determination"},
             {"name": "capabilities", "label": "Capabilities", "starts": ("capabilit",), "find": "firewall directory siem enterprise catalog vendors srg"},
             {"name": "control_set", "label": "Control set", "find": "baseline overlay dcsa cnssi custom revision"},
         ]},
        {"name": "poam", "label": "POA&M and risk", "icon": "flag",
         "find": "poam plan of action milestones emass remediation fix risk acceptance accept ao pool",
         "pages": [
             {"name": "poam", "label": "POA&M", "match": ("poam_detail",), "find": "emass plan of action milestones"},
             {"name": "remediate", "label": "Fix list", "match": ("remediate_checklist", "remediate_checklist_export"), "find": "remediation work list patches checklist"},
             {"name": "risk", "label": "Accepted risks", "match": ("risk_detail", "risk_edit", "risk_delete", "risk_toggle", "risk_new", "risk_accept", "risk_apply"),
              "find": "risk acceptance register accept apply"},
             {"name": "risk_systems", "label": "By system", "find": "systems hosts covered risk accepted"},
             {"name": "risk_pool", "label": "Requests", "match": ("risk_pool_export",), "find": "pool request export commit"},
         ]},
        {"name": "conmon", "label": "Monitoring", "icon": "activity", "needs": "splunk",
         "find": "continuous monitoring conmon qmulos splunk audit alerts logs",
         "pages": [
             {"name": "conmon", "label": "Overview", "match": ("conmon_dataset", "conmon_feed_run")},
             {"name": "conmon_qmulos", "label": "Qmulos", "find": "q-compliance q-audit control answers"},
             {"name": "conmon_splunk", "label": "Splunk", "find": "logs indexes retention alerts"},
         ]},
    ]},
    {"key": "data", "title": "Data", "items": [
        {"name": "collect", "label": "Scans", "icon": "radar", "role": "analyst",
         "find": "scan host scans pull collect ssh smb credentials results host lists",
         "pages": [
             {"name": "collect", "label": "Scans", "match": ("collect_scope_new", "collect_scope", "collect_scope_delete", "collect_run"), "find": "launch new scan targets schedule"},
             {"name": "collect_results", "label": "Results", "match": ("collect_pull", "collect_stop", "collect_status", "collect_forget_key", "collect_host"),
              "find": "scan results hosts reached failed"},
             {"name": "collect_lists", "label": "Host lists", "starts": ("collect_list",), "find": "targets file"},
             {"name": "collect_accounts", "label": "Credentials", "starts": ("collect_account", "collect_try"), "find": "accounts passwords ssh keys sudo"},
         ]},
        {"name": "evidence", "label": "Evidence", "icon": "archive",
         "find": "evidence documentation artifacts upload import folder zip ckl nessus watched review",
         "pages": [
             {"name": "imports", "label": "Import", "role": "analyst", "starts": ("import",), "find": "upload folder share path zip drop files"},
             {"name": "issm_import", "label": "Several programs", "role": "analyst", "find": "program folder every program sub-folders"},
             {"name": "sources", "label": "Watched folders", "role": "analyst", "starts": ("source",), "find": "watched folders share"},
             {"name": "evidence", "label": "Documents", "starts": ("evidence", "artifact"), "find": "artifacts documents files uploaded original"},
             {"name": "review_queue", "label": "To review", "find": "evidence queue awaiting review validate reject"},
         ]},
        {"name": "reports", "label": "Reports", "icon": "file-text", "find": "reports pdf print executive summary download export package",
         "pages": [
             {"name": "reports", "label": "Reports", "starts": ("report",), "find": "report template chapters"},
             {"name": "exports", "label": "Downloads", "find": "export download package csv zip assessor sheets"},
         ]},
    ]},
    {"key": "all", "title": "", "items": [
        {"name": "portfolio", "label": "All programs", "icon": "grid",
         "find": "all programs every ato portfolio side by side posture trends findings poam evidence status",
         "pages": [
             {"name": "portfolio", "label": "Programs", "match": ("system_new", "system_edit", "system_delete"), "find": "every ato new ato edit"},
             {"name": "review_status", "label": "Reviews", "find": "review status standing assessed signed off awaiting"},
             {"name": "issm_trends", "label": "Trends", "find": "trends progress month quarter year"},
             {"name": "review_findings", "label": "Findings", "find": "findings deficiencies every program domain enclave"},
             {"name": "issm_poam", "label": "POA&M", "find": "poam every program overdue scheduled acceptances"},
             {"name": "issm_evidence", "label": "Evidence", "match": ("review_evidence",), "find": "evidence currency age scans checklists"},
         ]},
    ]},
    {"key": "admin", "title": "Administration", "console": True, "items": [
        {"name": "users", "label": "Users", "icon": "users", "role": "admin", "match": ("user_new", "user_edit", "user_unlock"),
         "find": "users accounts local directory ldap unlock password new user"},
        {"name": "roles", "label": "Roles", "icon": "id-card", "role": "admin", "find": "roles permissions issm isso sca validator viewer"},
        {"name": "settings_page", "label": "Settings", "icon": "sliders", "role": "admin",
         "find": "settings banner classification lockout scanning deployment policy retention storage about",
         "pages": [
             {"name": "settings_page", "label": "General", "match": ("ldap_test", "banner_settings", "scan_settings", "deployment_policy", "settings_inspection")},
             {"name": "settings_retention", "label": "Storage"},
             {"name": "console", "label": "About", "starts": ("console",)},
         ]},
        {"name": "collect_repos", "label": "Connections", "icon": "plug", "role": "admin",
         "find": "connections integrations repositories tenable epo splunk directory ldap foreman satellite",
         "pages": [
             {"name": "collect_repos", "label": "Repositories", "starts": ("collect_repo",)},
             {"name": "directory_connection", "label": "Directory", "starts": ("directory_connection",)},
             {"name": "conmon_setup", "label": "Splunk", "starts": ("conmon_setup", "conmon_connection", "conmon_feed", "conmon_links")},
             {"name": "tenable_connection", "label": "Tenable.sc", "starts": ("tenable_connection",)},
             {"name": "epo_connection", "label": "Trellix ePO", "starts": ("epo_connection",)},
             {"name": "foreman_connection", "label": "Foreman", "starts": ("foreman_",)},
         ]},
        {"name": "checklist_templates", "label": "Checklists", "icon": "wrench", "find": "checklist templates deployment workbook",
         "pages": [
             {"name": "checklist_templates", "label": "New systems", "starts": ("checklist_",)},
             {"name": "readiness_workbook", "label": "Inspection", "role": "admin", "find": "workbook xlsx load revised checklist"},
         ]},
        {"name": "scoring", "label": "Grading", "icon": "award", "find": "grading scoring how the score is worked out method weights deadlines rating scale"},
        {"name": "audit_log", "label": "Audit log", "icon": "scroll-text", "role": "admin", "match": ("audit_clear",), "find": "audit log who did what events"},
        {"name": "history", "label": "Changes", "icon": "history", "role": "analyst", "match": ("undo", "redo"), "find": "history undo redo changes uploads"},
    ]},
]
CONSOLE_TABS = frozenset(item["name"] for group in NAV if group.get("console") for item in group["items"])


def _places():
    """Every place a URL may belong to, as (group key, entry, page or None)."""
    for group in NAV:
        for item in group["items"]:
            yield group["key"], item, None
            for page in item.get("pages", ()):
                yield group["key"], item, page


def _index() -> tuple[dict, list]:
    """(URL name -> (group, entry, page), [(prefix, place)] longest prefix first). A page claims a name before its entry."""
    exact: dict[str, tuple] = {}
    starts: list[tuple[str, tuple]] = []
    found = list(_places())
    for key, item, page in sorted(found, key=lambda place: place[2] is None):
        node = page or item
        place = (key, item["name"], page["name"] if page else "")
        for name in (node["name"], *node.get("match", ())):
            exact.setdefault(name, place)
        starts.extend((prefix, place) for prefix in node.get("starts", ()))
    starts.sort(key=lambda entry: -len(entry[0]))
    return exact, starts


_EXACT, _STARTS = _index()
# Where a page that nothing above claims belongs, by how its name begins: a page added later is never left outside.
FALLBACK = sorted([
    ("stig", "stigs"), ("vuln", "vulns"), ("tenable", "vulns"), ("control", "controls"), ("capabilit", "controls"), ("conmon", "conmon"),
    ("poam", "poam"), ("risk", "poam"), ("remediate", "poam"), ("asset", "assets"), ("hardware", "assets"), ("software", "assets"),
    ("validation", "assets"), ("verification", "assets"), ("deltas", "assets"), ("epo", "assets"), ("topology", "topology"), ("ports", "topology"),
    ("network", "topology"), ("readiness", "readiness"), ("system", "portfolio"), ("overview", "home"), ("home", "home"),
    ("import", "evidence"), ("source", "evidence"), ("evidence", "evidence"), ("artifact", "evidence"), ("collect", "collect"),
    ("directory", "directory_users"), ("issm", "portfolio"), ("review", "portfolio"), ("deployment", "deployments"), ("report", "reports"),
    ("user", "users"), ("role", "roles"), ("settings", "settings_page"), ("banner", "settings_page"), ("ldap", "settings_page"),
    ("console", "settings_page"), ("checklist_", "checklist_templates"), ("audit", "audit_log"), ("history", "history"),
    ("undo", "history"), ("redo", "history"),
], key=lambda entry: -len(entry[0]))
_GROUP_OF = {item["name"]: group["key"] for group in NAV for item in group["items"]}


def place_of(url_name: str) -> tuple[str, str, str]:
    """Where a URL belongs: (group key, entry name, page name), each '' where it has none."""
    name = url_name or ""
    found = _EXACT.get(name)
    if found is not None:
        return found
    for prefix, place in _STARTS:
        if name.startswith(prefix):
            return place
    for prefix, entry in FALLBACK:
        if name.startswith(prefix):
            return _GROUP_OF[entry], entry, ""
    return "", "", ""


def all_programs(url_name: str) -> bool:
    """Whether a page is about every program at once rather than the one chosen in the top bar."""
    return place_of(url_name)[1] == "portfolio"


def connected() -> set[str]:
    """The optional connections that exist: "splunk", "epo", "tenable". Their pages are listed only once one does.
    Monitoring ("splunk") is also listed once a feed exists: exports of Splunk or Q-Compliance imported as files make one."""
    out = set()
    try:
        from conmon.models import Connection, Feed
        from epo.models import Server
        from vulns.models import ScConnection

        for key, model in (("splunk", Connection), ("splunk", Feed), ("epo", Server), ("tenable", ScConnection)):
            if key not in out and model.objects.exists():
                out.add(key)
    except Exception:  # noqa: BLE001 - the tables are not there yet (first start): nothing optional is listed
        pass
    return out


def _may(user, node: dict, have: set[str]) -> bool:
    return has_role(user, node.get("role", "viewer")) and (not node.get("needs") or node["needs"] in have)


def build_nav(user, url_name: str = "", have: set[str] | None = None) -> tuple[list[dict], dict | None]:
    """The sidebar and the tabs of the open page, for one person: (groups, tabs).

    groups: [{key, title, items: [{name, label, icon, url, active}]}] (Administration's entries while one of its pages is
    open, the others otherwise); tabs: {label, pages: [{name, label, url, active}]} for an entry with more than one page
    the person may open, else None."""
    from django.urls import reverse

    have = connected() if have is None else have
    group_key, entry, page_name = place_of(url_name)
    in_admin = entry in CONSOLE_TABS
    groups, tabs = [], None
    for group in NAV:
        if bool(group.get("console")) != in_admin:
            continue
        items = []
        for item in group["items"]:
            if not _may(user, item, have):
                continue
            pages = [page for page in item.get("pages", ()) if _may(user, page, have)]
            active = item["name"] == entry
            items.append({"name": item["name"], "label": item["label"], "icon": item["icon"], "active": active,
                          "url": reverse(pages[0]["name"] if pages else item["name"])})
            if active and len(pages) > 1:
                current = page_name or pages[0]["name"]
                tabs = {"label": item["label"], "pages": [{"name": page["name"], "label": page["label"], "url": reverse(page["name"]),
                                                           "active": page["name"] == current} for page in pages]}
        if items:
            groups.append({"key": group["key"], "title": group["title"], "items": items})
    return groups, tabs


def admin_url(user) -> str:
    """Where Administration in the profile menu leads ('' for somebody who may open none of it)."""
    from django.urls import reverse

    for group in NAV:
        if group.get("console"):
            for item in group["items"]:
                if has_role(user, item.get("role", "viewer")) and item["name"] != "scoring":
                    pages = [page for page in item.get("pages", ()) if has_role(user, page.get("role", "viewer"))]
                    return reverse(pages[0]["name"] if pages else item["name"])
    return ""


def _open_counts(request) -> dict:
    """Open CAT I STIG findings and open critical vulnerabilities of the selected ATO, each for its own sidebar entry
    (5.4: the two are never added together outside the executive overview)."""
    try:
        from posture.services import scorecard_for

        system = request.scope.system
        if system is None:
            return {"stigs": 0, "vulns": 0}
        from vulns import counting

        facts = scorecard_for(system).facts
        # (5.4.1) critical vulnerabilities as the person counts them: each once (the default), or every finding
        return {"stigs": facts["stig"]["cat1"]["open"], "vulns": counting.shown(facts["vuln"], counting.mode(request.user))["critical"]}
    except Exception:
        return {"stigs": 0, "vulns": 0}


def _vuln_mode(user) -> str:
    from vulns import counting

    return counting.mode(user)


def _running_job(request):
    """The import or undo that is queued or running, for the pill in the top bar."""
    try:
        from ingest.models import Job

        return Job.objects.filter(status__in=[Job.Status.QUEUED, Job.Status.RUNNING]).order_by("id").first()
    except Exception:
        return None


def _initials(label: str) -> str:
    """Two letters for the profile button: of a first and a last name, or the start of an account's name."""
    words = [word for word in (label or "").replace(".", " ").replace("_", " ").replace("-", " ").split() if word[:1].isalnum()]
    if len(words) >= 2:
        return (words[0][0] + words[-1][0]).upper()
    return (words[0][:2] if words else "?").upper()


def site(request):
    from django.urls import reverse

    user = getattr(request, "user", None)
    authed = bool(user and user.is_authenticated)
    match = getattr(request, "resolver_match", None)
    url_name = getattr(match, "url_name", "") or ""
    nav, tabs = build_nav(user, url_name) if authed else ([], None)
    _group, section, page = place_of(url_name)
    can_edit = has_role(user, "analyst") if authed else False
    return {
        "APP_NAME": settings.APP_NAME,
        "ORG_NAME": settings.ORG_NAME,
        "APP_VERSION": settings.VERSION,
        "classification": classification_banner(),
        "nav": nav,
        "nav_section": section,
        "nav_page": page or (tabs["pages"][0]["name"] if tabs else ""),
        "nav_tabs": tabs,
        "in_console": section in CONSOLE_TABS,
        "admin_url": admin_url(user) if authed else "",
        "initials": _initials(getattr(user, "label", "") or getattr(user, "username", "")) if authed else "",
        # (5.5) a page about every program at once: the program menu says "All programs" while one is open
        "scope_all": all_programs(url_name),
        "all_programs_url": reverse("portfolio"),
        "scope": getattr(request, "scope", None) if authed else None,
        "open_counts": SimpleLazyObject(lambda: _open_counts(request)) if authed else {},
        # (5.4.1) how this person counts vulnerabilities: "unique" (each once, the default) or "cumulative" (every finding)
        "vuln_mode": _vuln_mode(user) if authed else "unique",
        "running_job": SimpleLazyObject(lambda: _running_job(request)) if can_edit else None,
        "can_edit": can_edit,
        "is_admin": has_role(user, "admin") if authed else False,
        "ldap_enabled": settings.LDAP["ENABLED"],
        # what the person may do on a page (core/permissions.py): one page for every role, with the actions of each
        "ws": abilities(user) if authed else {},
    }
