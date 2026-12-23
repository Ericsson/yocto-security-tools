# Copyright (C) 2026 Ericsson AB
# SPDX-License-Identifier: MIT
"""One monotonic deadline shared by native backend host operations."""
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass


def validate_bounded_ints(
    obj: object,
    ceilings: Mapping[str, int],
    *,
    floor: int = 1,
    error_cls: type[Exception] = ValueError,
    labels: Mapping[str, str] | None = None,
) -> None:
    """Validate that each named attribute on ``obj`` is a bounded ``int``.

    Every attribute named in ``ceilings`` must be a non-bool ``int`` between
    ``floor`` and its ceiling, inclusive. Raises ``error_cls`` naming the
    attribute (or its entry in ``labels``, if given) on violation.
    """
    for name, ceiling in ceilings.items():
        value = getattr(obj, name)
        label = name if labels is None else labels[name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise error_cls(f"{label} must be an integer")
        if value < floor or value > ceiling:
            raise error_cls(f"{label} must be between {floor} and {ceiling}")


class RuntimeTimeoutError(TimeoutError):
    """A native operation exhausted its allowed share of the session time."""

    def __init__(self, message: str,
                 payload: dict[str, object] | None = None) -> None:
        super().__init__(message)
        self.payload = payload


@dataclass(frozen=True)
class SessionDeadline:
    """Immutable end time backed by an injectable monotonic clock."""

    expires_at: float
    clock: Callable[[], float] = time.monotonic

    @classmethod
    def from_timeout(cls, timeout_seconds: float,
                     clock: Callable[[], float] = time.monotonic) -> "SessionDeadline":
        """Create one deadline without refreshing it on later operations."""
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise ValueError("session timeout must be a number")
        if timeout_seconds <= 0:
            raise ValueError("session timeout must be positive")
        return cls(clock() + float(timeout_seconds), clock)

    def remaining(self) -> float:
        """Return nonnegative seconds left in the original session budget."""
        return max(0.0, self.expires_at - self.clock())

    @property
    def expired(self) -> bool:
        """Return whether no session time remains."""
        return self.remaining() <= 0.0

    def require(self, operation: str) -> float:
        """Return remaining seconds or reject new work after expiry."""
        remaining = self.remaining()
        if remaining <= 0.0:
            raise RuntimeTimeoutError(
                f"session deadline exhausted before {operation}")
        return remaining
