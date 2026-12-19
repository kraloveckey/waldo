from datetime import datetime

import pytest

from waldo.cron import parse


def test_weekday_digest() -> None:
    cron = parse("0 9 * * 1-5")
    wed_noon = datetime(2026, 12, 2, 12, 56)
    assert cron.previous(wed_noon) == datetime(2026, 12, 2, 9, 0)
    assert cron.previous(datetime(2026, 12, 2, 8, 59)) == datetime(2026, 12, 1, 9, 0)
    assert cron.previous(datetime(2026, 12, 6, 23, 0)) == datetime(2026, 12, 4, 9, 0)  # Sunday → Friday
    assert cron.matches(datetime(2026, 12, 2, 9, 0)) and not cron.matches(datetime(2026, 12, 5, 9, 0))


def test_steps_lists_and_sunday_seven() -> None:
    assert parse("*/15 * * * *").minutes == frozenset({0, 15, 30, 45})
    assert parse("0,30 8-10 * * *").hours == frozenset({8, 9, 10})
    assert parse("30 8 * * 7").weekdays == frozenset({0})
    assert parse("30 8 * * 1").previous(datetime(2026, 12, 2, 0, 0)) == datetime(2026, 11, 30, 8, 30)


def test_day_or_weekday_when_both_restricted() -> None:
    cron = parse("0 0 1 * 1")  # the 1st of the month or any Monday
    assert cron.matches(datetime(2026, 12, 1, 0, 0)) and cron.matches(datetime(2026, 12, 7, 0, 0))


@pytest.mark.parametrize("bad", ["0 9 * *", "60 9 * * *", "0 9 * * 8", "*/0 * * * *", "0 x * * *"])
def test_invalid(bad: str) -> None:
    with pytest.raises(ValueError):
        parse(bad)
