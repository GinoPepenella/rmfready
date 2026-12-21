"""The one grading scale.

Every figure from 0 to 100 that the application shows is read on this scale, wherever it is shown: the posture score of
an ATO, each area and each measure behind it, a share on the inspection checklist, a compliance percentage, a meter.
Five bands, and for each band one letter, one word and one colour that never part company:

    A   Superior         90 and above    passing     dark green
    B   Commendable      80 to 89.9      passing     green
    C   Satisfactory     70 to 79.9      passing     yellow
    D   Marginal         60 to 69.9      not passing orange
    F   Unsatisfactory   under 60        not passing red

The five words are the ratings DCSA gives a security review, and the ten-point bands are the ones a letter grade is
read on everywhere else, so the letter and the word are two names for the same band and cannot disagree. The four
thresholds are part of the method (posture/config.py) and, like the rest of it, cannot be changed by an installation.

Why five and no finer: a plus or a minus on a letter claims a precision the arithmetic underneath does not have, and
two scales on one number (eleven letters and four ratings, as before 5.6) can only ever disagree. The number itself is
shown to one decimal beside the band, for anybody who wants to see it move.
"""
from __future__ import annotations

from dataclasses import dataclass

NO_DATA = "No data"


@dataclass(frozen=True)
class Band:
    key: str          # what its lowest score is kept under in the method ("" for the lowest band and for no data)
    letter: str
    label: str
    tone: str         # the colour class every page gives it
    icon: str
    passing: bool


# Best first. The lowest band has no threshold of its own: it is whatever is under the one above it.
BANDS: tuple[Band, ...] = (
    Band("superior", "A", "Superior", "good-strong", "award", True),
    Band("commendable", "B", "Commendable", "good", "circle-check", True),
    Band("satisfactory", "C", "Satisfactory", "warning", "check", True),
    Band("marginal", "D", "Marginal", "serious", "triangle-alert", False),
    Band("", "F", "Unsatisfactory", "critical", "octagon-alert", False),
)
NONE = Band("", "–", NO_DATA, "muted", "circle-help", False)
BY_LABEL = {band.label: band for band in BANDS} | {NO_DATA: NONE}
LOWEST_PASSING = "satisfactory"

SUPERIOR, COMMENDABLE, SATISFACTORY, MARGINAL, UNSATISFACTORY = (band.label for band in BANDS)
ORDER = [band.label for band in reversed(BANDS)]          # worst first
PASSING = tuple(band.label for band in BANDS if band.passing)

def thresholds(cfg: dict | None = None) -> dict:
    """The lowest score of each band but the last: the method's. (`cfg` is the method a caller already has at hand;
    the tests pass other values through it to hold the arithmetic.)"""
    if cfg is None:
        from .config import METHOD as cfg
    return dict(cfg["ratings"])


def band_for(value, cfg: dict | None = None) -> Band:
    """The band a figure from 0 to 100 falls in (the `NONE` band for no figure at all)."""
    if value is None or value == "":
        return NONE
    try:
        value = float(value)
    except (TypeError, ValueError):
        return NONE
    marks = thresholds(cfg)
    for band in BANDS:
        if band.key and value >= marks[band.key]:
            return band
    return BANDS[-1]


def band_of(label: str) -> Band:
    """The band a rating word names (a word an earlier version stored is read as the band it meant)."""
    return BY_LABEL.get(EARLIER.get(label, label), NONE)


# What an earlier version called its lowest rating. A stored snapshot is scored again when the arithmetic changes
# (posture/services.py), so this only ever meets a row that could not be read.
EARLIER = {"Below Satisfactory": "Unsatisfactory"}


def rating_for(value, cfg: dict | None = None) -> str:
    return band_for(value, cfg).label


def letter_for(value, cfg: dict | None = None) -> str:
    return band_for(value, cfg).letter


def tone_for(value, cfg: dict | None = None) -> str:
    return band_for(value, cfg).tone


def passing_at(cfg: dict | None = None) -> float:
    """The score at which passing begins: the lowest score rated Satisfactory."""
    return thresholds(cfg)[LOWEST_PASSING]


def steps(cfg: dict | None = None, here: str = "") -> list[dict]:
    """The scale, worst first, for a legend: each band with its letter, its word, its range in words and its colour,
    and which of them a figure stands in."""
    marks = thresholds(cfg)
    out = []
    upper = None
    for band in BANDS:                                        # best first: the band above gives the upper end
        lower = marks.get(band.key) if band.key else None
        if upper is None:
            text = f"{lower:g} and above"
        elif lower is None:
            text = f"under {upper:g}"
        else:
            text = f"{lower:g} to {upper:g}"
        out.append({"label": band.label, "letter": band.letter, "range": text, "tone": band.tone, "icon": band.icon,
                    "passing": band.passing, "from": lower if lower is not None else 0, "here": band.label == here})
        upper = lower
    return list(reversed(out))
