"""The part of the Software Baseline Tool that talks to an endpoint, reads what it answers, and holds a
host's packages against the repositories they should have come from.

These four files are that tool's own (version 3.4.0), carried here unchanged so that RMF Ready reads a host exactly
as the tool does and benefits from everything it was checked against:

    swb_smb.py      SMB 2/3, NTLMv2 and the Remote Registry calls: how a Windows host is logged in to and read.
                    Read-only by construction: there is no code in it that could write to a host.
    swb_win.py      what is read from a Windows host's registry, and what is made of it (the software list, the OS).
    swb_rpm.py      the one `rpm -qa` a Linux host is asked for, and what is made of its answer.
    swb_source.py   the RPM source check: reading a repository's package list (repodata), and judging each installed
                    package by whether the repositories offer that very build and by the key it is signed with.

They are written to be imported by their own names from their own folder (swb_win imports swb_smb and swb_rpm that
way), so this package puts the folder on the path once and hands out those same module objects: there is then one
copy of each in the process, and an error raised in one is the error caught in another.
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import swb_rpm  # noqa: E402
import swb_smb  # noqa: E402
import swb_source  # noqa: E402
import swb_win  # noqa: E402

# swb_source puts the tool's "files" folder (its report writers) on the path as it loads. RMF Ready carries no such
# folder and writes its own pages, so the entry is taken off again: nothing is ever looked for there.
_FILES = os.path.join(os.path.dirname(_HERE), "files")
while _FILES in sys.path:
    sys.path.remove(_FILES)

__all__ = ["swb_rpm", "swb_smb", "swb_source", "swb_win"]
