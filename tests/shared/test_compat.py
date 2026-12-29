# SPDX-License-Identifier: MIT
from datetime import timedelta

from shared.compat import UTC, StrEnum


class _Color(StrEnum):
    RED = "red"


def test_strenum_behaves_like_str():
    assert _Color.RED == "red"
    assert str(_Color.RED) == "red"
    assert f"{_Color.RED}" == "red"


def test_utc_is_zero_offset():
    assert UTC.utcoffset(None) == timedelta(0)
