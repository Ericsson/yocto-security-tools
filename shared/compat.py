# SPDX-License-Identifier: MIT
"""Python 3.10 backports for names added in 3.11 (``datetime.UTC``, ``enum.StrEnum``)."""

import sys

if sys.version_info >= (3, 11):
    from datetime import UTC
    from enum import StrEnum
else:
    from datetime import timezone
    from enum import Enum

    UTC = timezone.utc

    class StrEnum(str, Enum):
        """Minimal ``enum.StrEnum`` backport: ``str()`` returns the value."""

        def __str__(self) -> str:
            return str(self.value)

        def __format__(self, format_spec: str) -> str:
            return str.__format__(str(self.value), format_spec)

        @staticmethod
        def _generate_next_value_(name, start, count, last_values):
            return name.lower()


__all__ = ["UTC", "StrEnum"]
