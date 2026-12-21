"""Read by Python at every start in the app image (it is in the virtual environment's site-packages).

psycopg's pure-Python driver finds PostgreSQL's client library with ctypes.util.find_library("pq"). On Alpine Linux
that lookup needs ldconfig's cache, gcc or ld, none of which the image has, so it would find nothing. The library is
where Alpine's libpq package puts it; this says so, for that one name only.
"""
import ctypes.util
import os

_LIBPQ = "/usr/lib/libpq.so.5"
_find_library = ctypes.util.find_library


def _find(name):
    if name == "pq" and os.path.exists(_LIBPQ):
        return _LIBPQ
    return _find_library(name)


ctypes.util.find_library = _find
