"""Time helpers. All timestamps produced by browserecon are UTC, ISO-8601 with 'Z'."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def utc_now_iso() -> str:
    return iso(utc_now())  # type: ignore[return-value]


def webkit_to_datetime(value: int | float | None) -> datetime | None:
    """Chromium stores times as microseconds since 1601-01-01 UTC. 0 means 'unset'."""
    if not value:
        return None
    try:
        return WEBKIT_EPOCH + timedelta(microseconds=int(value))
    except (OverflowError, ValueError):
        return None


def datetime_to_webkit(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = dt - WEBKIT_EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def filetime_ns_to_iso(ns: int | None) -> str | None:
    """os.stat *_ns values (Unix epoch ns) -> ISO UTC."""
    if ns is None:
        return None
    return iso(datetime.fromtimestamp(ns / 1e9, tz=timezone.utc))
