from django.core.management.base import BaseCommand

from controls import refdata


class Command(BaseCommand):
    help = ("Prove the capability catalog: every mapping taken from a STIG, an SRG or a vendor's guide is exactly the CCIs the rules "
            "of that benchmark cite in the STIG library, every curated control item resolves to the CCIs loaded for it, and every "
            "system-wide mapping is one its technology is listed for. --sync first brings the mappings in line with the releases "
            "the STIG library holds now. Exits 1 when a difference is found.")

    def add_arguments(self, parser):
        parser.add_argument("--sync", action="store_true", help="Bring the mappings in line with the STIG library on file before checking.")
        parser.add_argument("--all", action="store_true", help="List every difference, not only the first 40.")

    def handle(self, *args, **options):
        if options["sync"]:
            done = refdata.sync_capabilities()
            self.stdout.write(f"Brought in line with the STIG library: {done['components']} of {done['checked']} components mapped from a benchmark "
                              "were rebuilt.")
        result = refdata.verify_capabilities(limit=100000 if options["all"] else 40)
        self.stdout.write(f"Capability catalog built {result['built']} from {', '.join(result['archives'])}.")
        self.stdout.write(f"  {result['capabilities']} capabilities, {result['components']} components: {result['from_benchmarks']} mapped from "
                          f"{result['benchmarks']} benchmarks of the STIG library, {result['curated_only']} from curated control items alone.")
        self.stdout.write(f"  {result['mappings']:,} mappings are loaded: {result['from_rules']:,} are CCIs a rule of the component's benchmark cites, "
                          f"{result['curated']:,} come from curated control items; {result['system_wide']:,} are system-wide.")
        if result["not_in_cci_list"]:
            self.stdout.write(f"  {result['not_in_cci_list']} citations are of CCIs that DISA's CCI list does not have, and are not loaded.")
        if result["newer_in_library"]:
            self.stdout.write(f"  {result['newer_in_library']} components follow a newer release of their benchmark than the catalog was built from.")
        for line in result["problems"]:
            self.stdout.write(self.style.ERROR("  " + line))
        if result["problem_count"] > len(result["problems"]):
            self.stdout.write(self.style.ERROR(f"  … and {result['problem_count'] - len(result['problems'])} more (--all lists them)."))
        if not result["ok"]:
            self.stdout.write(self.style.ERROR(f"{result['problem_count']} difference(s) found."))
            raise SystemExit(1)
        self.stdout.write(self.style.SUCCESS("Every mapping is exactly what its source says."))
