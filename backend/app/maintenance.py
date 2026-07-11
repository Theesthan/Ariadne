"""Staleness / maintenance risk. Pure date arithmetic."""
from __future__ import annotations

from datetime import date

from .models import Dependency

STALE_DAYS = 730  # 2 years. Fixture separation: maintained deps max 700d, unmaintained min 760d.
VERY_STALE_DAYS = 1095  # 3 years


def age_days(dep: Dependency, today: date) -> int | None:
    return (today - dep.last_updated).days if dep.last_updated else None


def is_stale(dep: Dependency, today: date) -> bool:
    age = age_days(dep, today)
    return age is not None and age > STALE_DAYS
