"""Five-field cron expressions (minute hour day-of-month month day-of-week), no dependencies.

Supports ``*``, numbers, lists, ranges and steps (``*/15``, ``1-5``, ``0,30``). Day of week is
0–7 with 0 and 7 both Sunday. When both day fields are restricted a day matches either of them,
as in Vixie cron. Times are evaluated in the timezone the caller passes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

FIELDS = (("minute", 0, 59), ("hour", 0, 23), ("day", 1, 31), ("month", 1, 12), ("weekday", 0, 7))
LOOKBACK = timedelta(days=366)


@dataclass(frozen=True)
class Cron:
    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]  # 0 = Sunday
    any_day: bool
    any_weekday: bool

    def matches(self, moment: datetime) -> bool:
        return moment.minute in self.minutes and moment.hour in self.hours and self._day_matches(moment)

    def _day_matches(self, day: datetime) -> bool:
        if day.month not in self.months:
            return False
        day_ok = day.day in self.days
        weekday_ok = (day.isoweekday() % 7) in self.weekdays
        if self.any_day or self.any_weekday:
            return day_ok and weekday_ok
        return day_ok or weekday_ok

    def previous(self, moment: datetime) -> datetime | None:
        """The latest time at or before ``moment`` (minute precision) that matches, within a year."""
        moment = moment.replace(second=0, microsecond=0)
        slots = sorted(((h, m) for h in self.hours for m in self.minutes), reverse=True)
        day = moment.replace(hour=0, minute=0)
        for _ in range(LOOKBACK.days + 1):
            if self._day_matches(day):
                for h, m in slots:
                    candidate = day.replace(hour=h, minute=m)
                    if candidate <= moment:
                        return candidate
            day -= timedelta(days=1)
        return None


def _field(text: str, low: int, high: int, name: str) -> frozenset[int]:
    values: set[int] = set()
    for part in text.split(","):
        base, _, step_text = part.partition("/")
        step = int(step_text) if step_text else 1
        if step < 1:
            raise ValueError(f"{name}: step must be positive in {part!r}")
        if base == "*":
            start, end = low, high
        elif "-" in base:
            a, b = base.split("-", 1)
            start, end = int(a), int(b)
        else:
            start = int(base)
            end = high if step_text else start
        if not (low <= start <= high and low <= end <= high and start <= end):
            raise ValueError(f"{name}: {part!r} is outside {low}-{high}")
        values.update(range(start, end + 1, step))
    return frozenset(values)


def parse(expr: str) -> Cron:
    parts = expr.split()
    if len(parts) != 5:
        raise ValueError(f"cron expression must have 5 fields: {expr!r}")
    try:
        sets = [_field(p, low, high, name) for p, (name, low, high) in zip(parts, FIELDS, strict=True)]
    except ValueError as exc:
        raise ValueError(f"cron {expr!r}: {exc}") from exc
    weekdays = frozenset(d % 7 for d in sets[4])
    return Cron(sets[0], sets[1], sets[2], sets[3], weekdays, parts[2] == "*", parts[4] == "*")
