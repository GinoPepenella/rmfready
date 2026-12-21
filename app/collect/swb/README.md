# From the Software Baseline Tool

`swb_smb.py`, `swb_win.py`, `swb_rpm.py` and `swb_source.py` are copied, unchanged but for one report title, from the Software
Baseline Tool (version 3.4.0). RMF Ready's collector (`app/collect/`) drives them; it
does not alter them.

What RMF Ready adds around them is in `app/collect/`: the hardware facts (manufacturer, model, name, firmware and
Secure Boot), accounts kept encrypted, the scopes of an ATO, the repositories kept in the administrator console, and
the results shown beside the rest of the review.

Of `swb_source.py` RMF Ready uses the reading of a repository (`refresh_source`), the catalog (`Catalog`) and the
check itself (`run_check`); the tool's own report writers (which need its `files/build_xlsx.py`) are not called. The
tool speaks of "Foreman", the repository server it was written for: RMF Ready shows the same judgements with "the
repositories" in its place, since they hold for any RPM repository (Foreman, Satellite, Pulp, a plain mirror).
