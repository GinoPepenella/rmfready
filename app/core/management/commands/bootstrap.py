from django.core.management.base import BaseCommand

from core.models import DataVersion


class Command(BaseCommand):
    help = ("Idempotent start-up initialisation: load the bundled reference data (control catalogs, CCI list, capability catalog, "
            "DISA's STIG library and the STIG Readiness Guides VMware publishes) and bring derived data in line with this "
            "version (operating systems, risk acceptance, whitelists, which STIGs count, the score history).")

    def add_arguments(self, parser):
        parser.add_argument("--force-refdata", action="store_true", help="Reload the bundled reference data even when it is current.")

    def handle(self, *args, **options):
        from controls.refdata import load_reference_data

        DataVersion.objects.get_or_create(pk=1)
        result = load_reference_data(force=options["force_refdata"])
        self.stdout.write(f"reference data: controls {result['controls']}; CCI {result['cci']}; capabilities {result['capabilities']}")
        self._stig_library(options["force_refdata"])
        self._readiness()
        self._templates()
        from core import derived

        count = derived.refresh_all()
        DataVersion.bump()
        self.stdout.write(f"derived marks (operating systems, risk acceptance, whitelists, STIGs in use): rebuilt for {count} ATO{'s' if count != 1 else ''}")
        self._names()
        self._history()

    def _names(self) -> None:
        """(5.6) System validation became System health: the scans that page started carry its name where scans are listed."""
        try:
            from validation.services import rename_scopes

            renamed = rename_scopes()
        except Exception as exc:  # a name is a convenience: the application must still start
            self.stderr.write(f"health scans: could not be renamed ({exc.__class__.__name__}: {exc}); they keep the names they had.")
            return
        if renamed:
            self.stdout.write(f"health scans: {renamed} name{'s' if renamed != 1 else ''} changed from Validation to Health")

    def _readiness(self) -> None:
        """The inspection readiness checklist bundled with this release, and the rows the CCB's list of versions starts with."""
        from readiness import catalog

        try:
            result = catalog.ensure()
        except Exception as exc:  # the application must still start: a workbook can be loaded on the checklist's page
            self.stderr.write(f"readiness checklist: could not be loaded ({exc.__class__.__name__}: {exc}). Load the workbook on the checklist page.")
            return
        if result["status"] == "missing":
            self.stdout.write("readiness checklist: none bundled with this release")
        else:
            self.stdout.write(f"readiness checklist: {result['catalog'].filename} {'loaded' if result['status'] == 'loaded' else 'current'} ({result['items']} items)")

    def _templates(self) -> None:
        """The checklist templates for New System Certification that ship with this release (deployment/library.py). One that an
        administrator has edited is theirs and is left alone; a version a system is held to is never changed."""
        from deployment import library

        try:
            result = library.ensure()
        except Exception as exc:  # the application must still start: templates can be made on their page
            self.stderr.write(f"checklist templates: could not be loaded ({exc.__class__.__name__}: {exc}).")
            return
        parts = [f"{len(result['made'])} added" if result["made"] else "", f"{len(result['moved'])} moved to a newer shipped version" if result["moved"] else "",
                 f"{len(result['kept'])} kept as edited here" if result["kept"] else "",
                 f"{len(result['retired'])} of an earlier release switched off (the systems held to them stay on them)" if result.get("retired") else "",
                 f"{result['dropped']} untouched requirement{'s' if result['dropped'] != 1 else ''} of deployments as a whole taken away" if result.get("dropped") else ""]
        self.stdout.write("checklist templates: " + ("; ".join(part for part in parts if part) or "current"))

    def _history(self) -> None:
        """The trend lines are drawn from daily snapshots: after an update that changed the scoring, score them again."""
        from posture.services import ALGORITHM, refresh_snapshots, rescore_snapshots

        try:
            changed = rescore_snapshots()
            if changed:
                refresh_snapshots()
                self.stdout.write(f"score history: {changed} daily snapshot{'s' if changed != 1 else ''} scored again with the {ALGORITHM} algorithm")
        except Exception as exc:  # the history is a convenience: the application must still start
            self.stderr.write(f"score history: could not be scored again ({exc.__class__.__name__}: {exc}); it keeps the scores it had.")

    def _stig_library(self, force: bool) -> None:
        """DISA's STIG library as bundled with this release: every benchmark, every rule and the CCIs it cites."""
        from stigs import library

        try:
            result = library.load_bundled(force=force)
        except Exception as exc:  # the application must still start: the library can be uploaded on its page
            self.stderr.write(f"STIG library: could not be loaded ({exc.__class__.__name__}: {exc}). Upload DISA's library on the STIG library page.")
            return
        if result["status"] == "missing":
            self.stdout.write("STIG library: none bundled with this release")
        elif result["status"] == "current":
            self.stdout.write(f"STIG library: {result.get('label') or result.get('library')} current ({result['benchmarks']} benchmarks)")
        else:
            self.stdout.write(f"STIG library: {result.get('label') or result.get('library')} loaded: {result['benchmarks']} benchmarks "
                              f"({result['created']} new, {result['updated']} moved to a newer release), {result['rules']:,} rules "
                              f"({result['new_rules']:,} new)")
        try:
            vendor = library.load_vendor(force=force)
        except Exception as exc:
            self.stderr.write(f"vendor STIGs: could not be loaded ({exc.__class__.__name__}: {exc}). They can be uploaded on the STIG library page.")
            return
        if vendor["status"] == "current":
            self.stdout.write(f"vendor STIGs: {vendor.get('label')} current ({vendor['benchmarks']} benchmarks)")
        elif vendor["status"] == "loaded":
            self.stdout.write(f"vendor STIGs: {vendor.get('label')} loaded: {vendor['benchmarks']} benchmarks ({vendor['created']} new, "
                              f"{vendor['updated']} moved to a newer release), {vendor['rules']:,} rules")
        self._capabilities()

    def _capabilities(self) -> None:
        """The capability catalog is mapped from STIGs and SRGs: bring it in line with the releases the library holds now."""
        from controls.refdata import sync_capabilities

        try:
            changed = sync_capabilities()
        except Exception as exc:  # the catalog as shipped stays in force
            self.stderr.write(f"capability catalog: could not be brought in line with the STIG library ({exc.__class__.__name__}: {exc}).")
            return
        if changed["components"]:
            self.stdout.write(f"capability catalog: {changed['components']} mapping{'s' if changed['components'] != 1 else ''} brought in line with "
                              "the STIG and SRG releases in the library")
