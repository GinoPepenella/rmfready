from __future__ import annotations

import string

from django.core.exceptions import ValidationError


class ComplexityValidator:
    """Require upper, lower, digit and special characters (local accounts)."""

    MESSAGE = "The password must contain an uppercase letter, a lowercase letter, a digit and a special character."

    def validate(self, password, user=None):
        classes = (
            any(c.isupper() for c in password),
            any(c.islower() for c in password),
            any(c.isdigit() for c in password),
            any((c in string.punctuation) or c.isspace() for c in password),
        )
        if not all(classes):
            raise ValidationError(self.MESSAGE, code="password_complexity")

    def get_help_text(self):
        return self.MESSAGE
