from django import template

register = template.Library()


@register.filter
def days_since(row, now):
    """Days since an account's last logon (None when it never logged on)."""
    return row.days(now)


@register.filter
def rdn(dn):
    from directory.ldapread import rdn as first

    return first(dn or "")


@register.filter
def ou_path(dn):
    """'OU=Computers,OU=PRGM3,OU=Programs,DC=x,DC=y' -> 'Programs / PRGM3 / Computers'."""
    import re

    from directory.ldapread import rdn as first

    parts = [first(part) for part in re.split(r"(?<!\\),", dn or "") if part.strip().lower().startswith(("ou=", "cn="))]
    return " / ".join(reversed(parts))
