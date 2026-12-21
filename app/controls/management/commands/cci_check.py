from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from controls import refdata
from controls.models import Cci
from stigs.models import Rule


class Command(BaseCommand):
    help = ("Check that the CCI-to-control references in the database are exactly those of DISA's CCI list: the list bundled with "
            "this release, or a U_CCI_List.xml / .zip you downloaded yourself (--xml). Also checks that every STIG rule on file is "
            "linked to exactly the CCIs it cites. Exits 1 when a difference is found.")

    def add_arguments(self, parser):
        parser.add_argument("--xml", help="DISA's U_CCI_List.xml or U_CCI_List.zip to check against, instead of the bundled list.")
        parser.add_argument("--all", action="store_true", help="List every difference, not only the first 40.")

    def handle(self, *args, **options):
        source = None
        if options["xml"]:
            path = Path(options["xml"])
            if not path.is_file():
                raise CommandError(f"{path}: no such file")
            try:
                source = refdata.read_cci_xml(path.read_bytes())
            except Exception as exc:
                raise CommandError(f"{path}: cannot be read as DISA's CCI list ({exc})") from exc
        result = refdata.verify_cci(source, limit=100000 if options["all"] else 40)
        where = f"{options['xml']} (version {result['version']})" if source else f"the bundled CCI list (version {result['version']})"
        self.stdout.write(f"Checked against {where}: {result['ccis']:,} CCIs.")
        for rev, figures in result["revisions"].items():
            outside = result["outside_catalog"][rev]
            self.stdout.write(
                f"  Revision {rev}: {figures['references']:,} references for {figures['ccis']:,} CCIs are in the list and loaded; "
                f"{figures['carried']:,} more are carried over by control number for {figures['carried_ccis']:,} CCIs the list places only "
                f"in another revision" + (f"; {outside:,} references name controls outside NIST's Revision {rev} catalog "
                                          "(the privacy controls of Appendix J) and are not loaded" if outside else "") + ".")
        self.stdout.write(f"  {result['legacy']:,} CCIs the list places in Revision 3 only are read by the control number of that reference "
                          "(a control counts one only where a STIG check still cites it).")
        self.stdout.write(f"  {result['unplaced']:,} CCIs have no control of either catalog to go to (the list gives them no reference, "
                          "or places them at a control that no longer exists or at a privacy control of Appendix J).")

        # every rule is linked to exactly the CCIs it cites (where the list knows them)
        known = dict(Cci.objects.values_list("cci_id", "pk"))
        links: dict[int, set[int]] = {}
        for rule_id, cci_id in Rule.cci_refs.through.objects.values_list("rule_id", "cci_id").iterator(chunk_size=5000):
            links.setdefault(rule_id, set()).add(cci_id)
        wrong = unknown = rules = 0
        for rule_id, ccis in Rule.objects.values_list("pk", "ccis").iterator(chunk_size=5000):
            rules += 1
            cited = {known[c] for c in ccis or [] if c in known}
            unknown += sum(1 for c in ccis or [] if c not in known)
            if cited != links.get(rule_id, set()):
                wrong += 1
        self.stdout.write(f"  {rules:,} STIG rules on file: {wrong:,} whose links differ from the CCIs they cite; "
                          f"{unknown:,} citations of a CCI that is not in the list.")

        for line in result["problems"]:
            self.stdout.write(self.style.ERROR("  " + line))
        if result["problem_count"] > len(result["problems"]):
            self.stdout.write(f"  ... and {result['problem_count'] - len(result['problems'])} more (--all lists them)")
        if result["ok"] and not wrong:
            self.stdout.write(self.style.SUCCESS("OK: the loaded CCI mapping matches the list."))
            return
        if wrong:
            self.stdout.write(self.style.ERROR("  Run `manage.py bootstrap --force-refdata` to rebuild the rule links."))
        raise CommandError(f"{result['problem_count'] + wrong} difference(s) found.")
