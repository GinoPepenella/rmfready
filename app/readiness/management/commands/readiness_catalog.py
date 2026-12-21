import json

from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
    help = ("The inspection readiness checklist. Without arguments: say what is on file. --load WORKBOOK puts a site's workbook in "
            "place of the one in use (answers stay with their items). --build WORKBOOK writes the file a release bundles.")

    def add_arguments(self, parser):
        parser.add_argument("--load", metavar="WORKBOOK", help="An .xlsx to load in place of the checklist in use.")
        parser.add_argument("--build", metavar="WORKBOOK", help="An .xlsx to write readiness/data/checklist.json from (for a release).")
        parser.add_argument("--check", metavar="WORKBOOK", help="Read an .xlsx and say what it holds, loading nothing.")

    def handle(self, *args, **options):
        from readiness import catalog, mapping, workbook
        from readiness.models import Catalog, Item

        if options["build"] or options["check"]:
            try:
                doc = catalog.build(options["build"] or options["check"])
            except (workbook.WorkbookError, OSError) as exc:
                raise CommandError(str(exc)) from exc
            for sheet in doc["checklists"]:
                self.stdout.write(f"  {sheet['sheet']}{' (hidden)' if sheet['hidden'] else ''}: {len(sheet['items'])} items, checklist {sheet['kind'] or 'not recognised'}")
            for name in doc.get("reference", []):
                self.stdout.write(f"  {name}: a site's reference sheet, left out")
            for name in doc["skipped"]:
                self.stdout.write(f"  {name}: not laid out as a checklist, left out")
            if options["build"]:
                catalog.BUNDLED.parent.mkdir(parents=True, exist_ok=True)
                catalog.BUNDLED.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
                self.stdout.write(f"written: {catalog.BUNDLED}")
            return
        if options["load"]:
            try:
                made = catalog.load(catalog.build(options["load"]), by="command line")
            except (workbook.WorkbookError, OSError) as exc:
                raise CommandError(str(exc)) from exc
            summary = made.summary
            self.stdout.write(f"loaded {made.filename}: {summary['added']} items added, {summary['changed']} reworded, {summary['retired']} retired")
            return
        current = Catalog.objects.first()
        if current is None:
            self.stdout.write("no checklist is on file (start the program once, or --load a workbook)")
            return
        self.stdout.write(f"{current.filename} ({'bundled' if current.bundled else 'loaded by ' + (current.loaded_by or 'somebody')}, {current.loaded_at:%Y-%m-%d})")
        for kind, label in Item.Kind.choices:
            items = Item.objects.filter(kind=kind, retired=False)
            modes = {mode: 0 for mode in (mapping.AUTO, mapping.ASSISTED, mapping.MANUAL)}
            for item in items:
                modes[mapping.of(kind, item.number).mode] += 1
            self.stdout.write(f"  {label}: {items.count()} items ({modes['auto']} automated, {modes['assisted']} pre-filled, {modes['manual']} manual)")
