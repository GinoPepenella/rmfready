"""The two banners an administrator sets: the consent notice on the sign-in page, and the classification marking.

Both can be given in the configuration file (RMFREADY_LOGIN_BANNER, RMFREADY_CLASSIFICATION,
RMFREADY_CLASSIFICATION_COLOR), which is how the installer sets them. Once they are saved on the
Administration page, what was saved there is used instead, and can be changed without touching the
server. They are kept in the database with the rest of the settings, so an update or a restore
keeps them.
"""
from __future__ import annotations

import re

from django.conf import settings
from django.core.cache import cache
from django.utils import timezone

from .models import DataVersion, Setting

SETTING_KEY = "banners"
_CACHE_KEY = "rmfready:banners"
MAX_CONSENT = 8000
MAX_MARKING = 120
_HEX = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")

# The Standard Mandatory DoD Notice and Consent Banner (DoD CIO memorandum of 9 May 2008, "Policy on Use of
# Department of Defense Information Systems: Standard Consent Banner and User Agreement"), as the STIGs require it.
DOD_NOTICE = (
    "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.\n\n"
    "By using this IS (which includes any device attached to this IS), you consent to the following conditions:\n\n"
    "-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, "
    "penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), "
    "and counterintelligence (CI) investigations.\n\n"
    "-At any time, the USG may inspect and seize data stored on this IS.\n\n"
    "-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and "
    "search, and may be disclosed or used for any USG-authorized purpose.\n\n"
    "-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your "
    "personal benefit or privacy.\n\n"
    "-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring "
    "of the content of privileged communications, or work product, related to personal representation or services by attorneys, "
    "psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See "
    "User Agreement for details."
)

# Standard markings and their banner colours (background, text).
MARKINGS = [
    ("UNCLASSIFIED", "#007a33", "#ffffff"),
    ("CUI", "#502b85", "#ffffff"),
    ("CONFIDENTIAL", "#0033a0", "#ffffff"),
    ("SECRET", "#c8102e", "#ffffff"),
    ("TOP SECRET", "#ff8c00", "#000000"),
    ("TOP SECRET//SCI", "#fce83a", "#000000"),
]

# A colour may be given by name. The names of the standard levels give the standard colours (red is SECRET's red).
COLORS = {
    "red": "#c8102e", "orange": "#ff8c00", "yellow": "#fce83a", "green": "#007a33", "blue": "#0033a0", "purple": "#502b85",
    "black": "#000000", "white": "#ffffff", "gray": "#52514e", "grey": "#52514e", "silver": "#c0c0c0", "brown": "#7b3f00", "maroon": "#800000",
    "navy": "#000080", "teal": "#008080", "olive": "#808000", "gold": "#ffd700", "pink": "#ff69b4", "magenta": "#ff00ff", "cyan": "#00ffff", "lime": "#00ff00",
}


def color_code(text: str) -> str:
    """The code of a colour typed as a name ("red") or as a code, with or without its #. '' for anything else."""
    typed = "".join((text or "").lower().split())
    if typed in COLORS:
        return COLORS[typed]
    code = typed if typed.startswith("#") else f"#{typed}"
    return code if _HEX.match(code) else ""


def color_name(code: str) -> str:
    """A stored colour as a person would type it: its name where it has one."""
    return next((name for name, known in COLORS.items() if known == (code or "").lower()), code or "")


def _stored() -> dict:
    # Keyed by the data version, which save() and reset() bump: every web worker shows a change at once.
    key = f"{_CACHE_KEY}:{DataVersion.current()}"
    found = cache.get(key)
    if found is None:
        found = Setting.get(SETTING_KEY, {}) or {}
        if not isinstance(found, dict):
            found = {}
        cache.set(key, found, 300)
    return found


def current() -> dict:
    """The banners in force: what Administration saved, else what the configuration file gives."""
    stored = _stored()
    saved = bool(stored.get("saved"))
    return {
        "consent": stored.get("consent", "") if saved else settings.LOGIN_BANNER,
        "classification": (stored.get("classification", "") if saved else settings.CLASSIFICATION).strip(),
        "color": (stored.get("color", "") if saved else settings.CLASSIFICATION_COLOR).strip(),
        "color_name": color_name((stored.get("color", "") if saved else settings.CLASSIFICATION_COLOR).strip()),
        "saved": saved, "by": stored.get("by", ""), "at": stored.get("at", ""),
        "is_dod": (stored.get("consent", "") if saved else settings.LOGIN_BANNER).strip() == DOD_NOTICE,
    }


def marking_colors(text: str, override: str = "") -> tuple[str, str]:
    """(background, text colour) for a classification marking: the standard colour of its level, or the override."""
    upper = (text or "").upper()
    bg, fg = "#52514e", "#ffffff"
    # longest first, so TOP SECRET//SCI is not read as TOP SECRET, and CONTROLLED ... as CUI
    for prefix, back, front in sorted(MARKINGS + [("CONTROLLED", "#502b85", "#ffffff")], key=lambda m: -len(m[0])):
        if upper.startswith(prefix):
            bg, fg = back, front
            break
    override = color_code(override)
    if override:
        bg = override
        fg = _readable_on(override)
    return bg, fg


def _readable_on(color: str) -> str:
    """Black or white, whichever reads better on `color`."""
    value = color.lstrip("#")
    if len(value) == 3:
        value = "".join(ch * 2 for ch in value)
    r, g, b = (int(value[i:i + 2], 16) / 255 for i in (0, 2, 4))

    def linear(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    luminance = 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
    return "#000000" if luminance > 0.179 else "#ffffff"


def clean(consent: str, classification: str, color: str) -> tuple[dict, list[str]]:
    """What a submitted form may store, and what is wrong with it."""
    errors = []
    consent = (consent or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    classification = " ".join((classification or "").split())
    color = (color or "").strip()
    if len(consent) > MAX_CONSENT:
        errors.append(f"The consent banner is longer than {MAX_CONSENT:,} characters.")
    if len(classification) > MAX_MARKING:
        errors.append(f"The classification marking is longer than {MAX_MARKING} characters.")
    if re.search(r"[<>]", classification):
        errors.append("The classification marking may not contain < or >.")
    if color and not color_code(color):
        errors.append(f"“{color[:30]}” is not a colour this page knows. Type a name such as red, green, blue, purple, orange or yellow, or a code such as "
                      "#c8102e. Leave it empty for the standard colour. Nothing was saved.")
    elif color and not classification:
        errors.append("Choose the classification as well: the banner is that marking, in the colour you give. Nothing was saved.")
    color = color_code(color)
    return {"consent": consent, "classification": classification, "color": color}, errors


def save(values: dict, username: str = "") -> None:
    Setting.put(SETTING_KEY, {**values, "saved": True, "by": username[:150], "at": timezone.now().isoformat()})
    DataVersion.bump()


def reset() -> None:
    """Go back to what the configuration file gives."""
    Setting.objects.filter(pk=SETTING_KEY).delete()
    DataVersion.bump()
