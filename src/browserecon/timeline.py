"""Merged Chrome + Edge timeline (UTC), built directly from the working copies.

browserecon builds its own timeline so both browsers are processed identically and the report
works even when Hindsight is not installed. Hindsight's richer output is kept alongside.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, asdict
from pathlib import Path

from .case import Case
from .compare import working_profiles
from .counting import open_sqlite
from .extensions import profile_extensions
from .hashing import sha256_file
from .timeutil import iso, webkit_to_datetime

TIMELINE_FIELDS = ["utc", "browser", "profile", "event", "url", "title", "detail", "source"]


@dataclass
class Event:
    utc: str
    browser: str
    profile: str
    event: str
    url: str | None
    title: str | None
    detail: str | None
    source: str


def _ts(v) -> str | None:
    return iso(webkit_to_datetime(v))


def _sql_events(db: Path, query: str, make) -> list[Event]:
    if not db.exists():
        return []
    try:
        con = open_sqlite(db)
    except Exception:
        return []
    try:
        return [e for row in con.execute(query) if (e := make(row)) is not None]
    except Exception:
        return []
    finally:
        con.close()


def profile_events(browser: str, prof: Path) -> list[Event]:
    p = prof.name
    ev: list[Event] = []
    hist = prof / "History"
    ev += _sql_events(hist,
        "SELECT v.visit_time, u.url, u.title, v.transition, u.visit_count "
        "FROM visits v JOIN urls u ON u.id = v.url",
        lambda r: Event(_ts(r[0]), browser, p, "visit", r[1], r[2],
                        f"transition={r[3] & 0xFF if r[3] is not None else ''} visit_count={r[4]}",
                        "History:visits") if _ts(r[0]) else None)
    ev += _sql_events(hist,
        "SELECT start_time, tab_url, target_path, total_bytes, end_time FROM downloads",
        lambda r: Event(_ts(r[0]), browser, p, "download", r[1], None,
                        f"target={r[2]} bytes={r[3]} end={_ts(r[4])}", "History:downloads")
        if _ts(r[0]) else None)
    cookies = prof / "Network" / "Cookies"
    if not cookies.exists():
        cookies = prof / "Cookies"
    ev += _sql_events(cookies, "SELECT creation_utc, host_key, name, expires_utc FROM cookies",
        lambda r: Event(_ts(r[0]), browser, p, "cookie_created", r[1], r[2],
                        f"expires={_ts(r[3])}", "Cookies") if _ts(r[0]) else None)
    ev += _sql_events(prof / "Web Data",
        "SELECT date_created, name, value, count FROM autofill",
        lambda r: Event(iso(_unix(r[0])), browser, p, "autofill", None, r[1],
                        f"count={r[3]}", "Web Data:autofill") if r[0] else None)
    bm = prof / "Bookmarks"
    if bm.exists():
        try:
            data = json.loads(bm.read_text(encoding="utf-8", errors="replace"))
            def walk(n, path):
                if n.get("type") == "url" and _ts(int(n.get("date_added", 0) or 0)):
                    ev.append(Event(_ts(int(n["date_added"])), browser, p, "bookmark_added",
                                    n.get("url"), n.get("name"), f"folder={path}", "Bookmarks"))
                for c in n.get("children", []) or []:
                    walk(c, f"{path}/{n.get('name', '')}")
            for k, root in (data.get("roots") or {}).items():
                if isinstance(root, dict):
                    walk(root, k)
        except (ValueError, OSError):
            pass
    for e in profile_extensions(prof):
        if e["install_time_utc"] and e["category"] != "residual":
            ev.append(Event(e["install_time_utc"], browser, p, "extension_installed",
                            f"chrome-extension://{e['id']}", e["name"],
                            f"category={e['category']} location={e['location']} "
                            f"from_webstore={e['from_webstore']} enabled={e['enabled']}",
                            "Secure Preferences:extensions.settings"))
    return ev


def _unix(v):
    from datetime import datetime, timezone
    try:
        return datetime.fromtimestamp(int(v), tz=timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def build_timeline(case: Case) -> list[dict]:
    events: list[Event] = []
    for browser, dirs in working_profiles(case).items():
        for prof in dirs:
            events += profile_events(browser, prof)
    events = [e for e in events if e.utc]
    events.sort(key=lambda e: e.utc)
    rows = [asdict(e) for e in events]
    out = case.out("analysis") / "timeline.csv"
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=TIMELINE_FIELDS)
        w.writeheader()
        w.writerows(rows)
    case.custody.log("timeline.build", target=str(out),
                     details={"events": len(rows), "sha256": sha256_file(out)})
    return rows
