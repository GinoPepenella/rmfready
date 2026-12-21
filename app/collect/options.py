"""How scans behave, for every scan: set once on Settings > Scanning, not on each credential.

    accept_banner   Accept SSH banners and prompts automatically (on unless switched off): a host that is new is trusted
                    on first contact, a consent banner shown before the login is passed over, and a prompt that asks to
                    accept a disclaimer is answered yes.
    timeout         Network timeout in seconds: how long a host gets to answer a connection (a slow SSH server needs more).
    lockout         Lockout protection: stop using a credential after `stop_after` failed logins in a row.
    reset_host      Reset host: a host that is sure to accept a credential. With it switched on, every scan logs in there
                    first, which proves the password before it goes anywhere else and clears the count of failed logins.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

from core.models import Setting

KEY = "scanning"
TIMEOUT_RANGE = (3, 300)
STOP_AFTER_RANGE = (1, 50)


@dataclass(frozen=True)
class Options:
    accept_banner: bool = True
    timeout: int = 10
    lockout: bool = True
    stop_after: int = 2
    reset_host: bool = False
    reset_hosts: str = ""

    def reset_targets(self) -> list[str]:
        """The reset hosts as addresses, when the reset host is switched on."""
        if not self.reset_host:
            return []
        from .targets import parse

        found, _problems = parse(self.reset_hosts)
        return [target.address for target in found]


def _number(value, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(value), high))
    except (TypeError, ValueError):
        return default


def clean(raw: dict | None) -> Options:
    raw = raw if isinstance(raw, dict) else {}
    base = Options()
    return Options(
        accept_banner=bool(raw.get("accept_banner", base.accept_banner)),
        timeout=_number(raw.get("timeout"), base.timeout, *TIMEOUT_RANGE),
        lockout=bool(raw.get("lockout", base.lockout)),
        stop_after=_number(raw.get("stop_after"), base.stop_after, *STOP_AFTER_RANGE),
        reset_host=bool(raw.get("reset_host", base.reset_host)),
        reset_hosts=" ".join(str(raw.get("reset_hosts") or "").split())[:500],
    )


def current() -> Options:
    try:
        return clean(Setting.get(KEY, {}))
    except Exception:  # noqa: BLE001 - a scan must not fail because a setting cannot be read: the defaults are safe
        return Options()


def save(options: Options) -> Options:
    Setting.put(KEY, asdict(options))
    return options


def from_post(post) -> tuple[Options, list[str]]:
    """What the Settings page sent -> (the options, what could not be accepted)."""
    from .targets import parse

    problems: list[str] = []
    reset_hosts = " ".join((post.get("reset_hosts") or "").replace(",", " ").split())
    reset_on = post.get("reset_host") == "on"
    if reset_hosts:
        _found, bad = parse(reset_hosts)
        if bad:
            problems.append("Reset host: " + "; ".join(bad[:3]))
    elif reset_on:
        problems.append("Reset host: give the address or name of the host to log in to first, or switch it off.")
    timeout = post.get("timeout", "")
    if str(timeout).strip() and not str(timeout).strip().isdigit():
        problems.append("Network timeout: a number of seconds.")
    return clean({
        "accept_banner": post.get("accept_banner") == "on", "timeout": timeout, "lockout": post.get("lockout") == "on",
        "stop_after": post.get("stop_after"), "reset_host": reset_on, "reset_hosts": reset_hosts,
    }), problems
