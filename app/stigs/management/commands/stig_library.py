from pathlib import Path

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = ("Import DISA's quarterly SRG-STIG library (U_SRG-STIG_Library_<Month>_<Year>.zip), one STIG's .zip or an XCCDF file "
            "into the STIG library. Newer releases become the newest known, their rules and CCIs replace the older ones, "
            "and every figure that depends on them is worked out again. Without a file: say which library is on record.")

    def add_arguments(self, parser):
        parser.add_argument("archive", nargs="?", help="The library .zip (or a STIG .zip, or an -xccdf.xml file).")
        parser.add_argument("--user", default="cli", help="Who to record as having imported it.")

    def handle(self, *args, **options):
        from stigs import library

        if not options["archive"]:
            self._status(library)
            return
        path = Path(options["archive"])
        if not path.is_file():
            raise CommandError(f"{path}: no such file")
        try:
            result = library.import_archive(path, username=options["user"])
        except library.LibraryError as exc:
            raise CommandError(str(exc)) from exc
        except OSError as exc:
            raise CommandError(f"{path}: {exc.strerror or exc}") from exc
        self.stdout.write(f"{result['library']}: {result['files']} XCCDF file{'s' if result['files'] != 1 else ''} in "
                          f"{result['archives']} archive{'s' if result['archives'] != 1 else ''}"
                          + (f", {result['unreadable']} unreadable" if result["unreadable"] else ""))
        self.stdout.write(f"  {result['benchmarks']} benchmarks: {result['created']} new to this installation, {result['updated']} moved to a newer "
                          f"release, {result['older']} older than the release already on file (kept as they were)")
        self.stdout.write(f"  {result['rules']:,} rules, {result['new_rules']:,} of them new; {result['unmapped']:,} cite no CCI")
        for line in result["names"][:60]:
            self.stdout.write(f"    {line}")
        if result["updated"] > len(result["names"]):
            self.stdout.write(f"    … and {result['updated'] - len(result['names'])} more")
        self.stdout.write("  Every ATO's figures have been worked out again against it.")

    def _status(self, library) -> None:
        state = library.status()
        bundled = state.get("bundled") or {}
        if state.get("library"):
            self.stdout.write(f"On record: {state.get('label') or state['library']} ({state.get('source', '')}), "
                              f"loaded {state.get('loaded_at', '')[:19].replace('T', ' ')}"
                              + (f" by {state['by']}" if state.get("by") else ""))
        else:
            self.stdout.write("On record: no library has been loaded")
        if bundled:
            self.stdout.write(f"Bundled with this release: {bundled.get('label') or bundled.get('library')} "
                              f"({bundled['benchmarks']} benchmarks, {bundled['rules']:,} rules)")
        self.stdout.write(f"Benchmarks on file: {state['benchmarks_on_file']}; checklists evaluated against an older release: {state['outdated_checklists']}")
