"""Signs of deleted browsing history in Chrome / Edge profiles.

1. When browsing data was last cleared: Preferences ``browser.last_clear_browsing_data_time``
   (WebKit microseconds, written by "Clear browsing data"), plus the boxes that were ticked in
   that dialog (``browser.clear_data.*``) and its time range.

2. Deleted rows of the History database. SQLite does not wipe a deleted row unless
   ``secure_delete`` is on: the bytes stay in
     * free pages (the freelist),
     * the unused gap between a page's cell pointers and its cells,
     * freeblocks (deleted cells inside a page), and
     * old page images in History-journal / History-wal.
   Those areas are read straight from the *evidence* copy (byte reads only, SQLite never opens it,
   so a -wal file is not checkpointed away). Every URL found there is looked up in the live
   ``urls`` table:
     * not in the table -> **deleted** (the row is gone);
     * in the table     -> an older copy of a row that still exists (e.g. before its visit count
                           changed), counted but not reported as deleted.
   Where the bytes in front of a URL still form a ``urls`` record header, the title, visit count,
   typed count and last visit time are recovered too.
"""
from __future__ import annotations

import csv
import json
import re
import struct
from pathlib import Path

from .case import Case
from .compare import BROWSERS
from .counting import open_sqlite
from .hashing import sha256_file
from .integrations.urlscan import URL_ASCII, _clean
from .timeutil import iso, webkit_to_datetime

CLEAR_BOXES = {
    "browsing_history": "browsing history", "download_history": "download history",
    "cookies": "cookies and site data", "cache": "cached images and files",
    "passwords": "passwords", "form_data": "autofill form data", "site_settings": "site settings",
    "hosted_apps_data": "hosted app data",
}
TIME_PERIODS = {0: "last hour", 1: "last 24 hours", 2: "last 7 days", 3: "last 4 weeks",
                4: "all time", 5: "older than 30 days", 6: "last 15 minutes"}
CSV_FIELDS = ["browser", "profile", "status", "where", "url", "title", "visit_count", "typed_count",
              "last_visit_utc", "offset"]


# ------------------------------------------------------------------------------- Preferences
def clear_info(profile: Path) -> dict:
    """Last "Clear browsing data" time and settings from Preferences."""
    try:
        prefs = json.loads((profile / "Preferences").read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {"found": False}
    br = prefs.get("browser") or {}
    raw = br.get("last_clear_browsing_data_time")
    try:
        when = iso(webkit_to_datetime(int(raw))) if raw not in (None, "", "0", 0) else None
    except (TypeError, ValueError):
        when = None
    cd = br.get("clear_data") or {}
    boxes = [label for key, label in CLEAR_BOXES.items() if cd.get(key) is True]
    period = cd.get("time_period")
    return {"found": True, "last_cleared_utc": when, "raw": raw,
            "boxes_ticked": boxes, "time_period": TIME_PERIODS.get(period, period)}


# ------------------------------------------------------------------------------- SQLite layout
def _varint(b: bytes, i: int) -> tuple[int, int]:
    v = 0
    for k in range(9):
        if i + k >= len(b):
            raise IndexError
        c = b[i + k]
        if k == 8:
            return (v << 8) | c, i + 9
        v = (v << 7) | (c & 0x7F)
        if c < 0x80:
            return v, i + k + 1
    raise IndexError


def unused_regions(data: bytes) -> list[tuple[str, int, int]]:
    """(where, start, end) byte ranges of a SQLite file that hold no live data."""
    if len(data) < 100 or not data.startswith(b"SQLite format 3\x00"):
        return []
    ps = struct.unpack(">H", data[16:18])[0]
    ps = 65536 if ps == 1 else ps
    reserved = data[20]
    npages = len(data) // ps
    regions: list[tuple[str, int, int]] = []
    free: set[int] = set()
    trunk = struct.unpack(">I", data[32:36])[0]
    seen = set()
    while 0 < trunk <= npages and trunk not in seen:      # freelist trunk + leaf pages
        seen.add(trunk)
        off = (trunk - 1) * ps
        nxt, cnt = struct.unpack(">II", data[off:off + 8])
        free.add(trunk)
        for k in range(min(cnt, (ps - 8) // 4)):
            leaf = struct.unpack(">I", data[off + 8 + 4 * k:off + 12 + 4 * k])[0]
            if 0 < leaf <= npages:
                free.add(leaf)
        trunk = nxt
    for pg in sorted(free):
        regions.append(("free page", (pg - 1) * ps, pg * ps))
    usable = ps - reserved
    for pg in range(1, npages + 1):
        if pg in free:
            continue
        base = (pg - 1) * ps
        h = base + (100 if pg == 1 else 0)
        kind = data[h]
        if kind not in (2, 5, 10, 13):                     # not a b-tree page (overflow, ptrmap...)
            continue
        hdr = 12 if kind in (2, 5) else 8
        ncell = struct.unpack(">H", data[h + 3:h + 5])[0]
        content = struct.unpack(">H", data[h + 5:h + 7])[0] or 65536
        gap_start, gap_end = h + hdr + 2 * ncell, base + min(content, usable)
        if gap_end > gap_start:
            regions.append(("unused space in page", gap_start, gap_end))
        fb = struct.unpack(">H", data[h + 1:h + 3])[0]
        hops = 0
        while fb and fb < usable and hops < 1000:              # freeblock chain: deleted cells
            nxt, size = struct.unpack(">HH", data[base + fb:base + fb + 4])
            if size >= 4:
                regions.append(("deleted cell", base + fb, base + fb + size))
            fb, hops = nxt, hops + 1
    return regions


# ------------------------------------------------------------------------------- record carving
def _int_value(b: bytes, i: int, st: int) -> tuple[int | None, int]:
    n = {0: 0, 1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8, 8: 0, 9: 0}[st]
    if st in (8, 9):
        return st - 8, i
    if st == 0:
        return None, i
    return int.from_bytes(b[i:i + n], "big", signed=True), i + n


def carve_url_record(b: bytes, url_pos: int) -> dict | None:
    """Try to read a ``urls`` row (id, url, title, visit_count, typed_count, last_visit_time,
    hidden, ...) whose url text starts at url_pos. The record header is parsed from the url
    column's serial type onwards and checked: text url and title, integer counts and a last visit
    time between 1995 and 2100."""
    for q in range(max(0, url_pos - 14), url_pos - 3):      # q = where the url's serial type starts
        # When a cell is freed its first 4 bytes become the freeblock header, which can wipe the
        # header-length byte and the id column's NULL marker, so parsing starts at the url type.
        try:
            types, i = [0], q
            while i < url_pos:
                st, i = _varint(b, i)
                types.append(st)
        except IndexError:
            continue
        if i != url_pos or len(types) < 6:
            continue
        url_t, title_t = types[1], types[2]
        if url_t < 13 or url_t % 2 == 0 or not (title_t == 0 or (title_t >= 13 and title_t % 2)):
            continue
        if any(t not in (0, 1, 2, 3, 4, 5, 6, 8, 9) for t in types[3:7]):
            continue
        ulen = (url_t - 13) // 2
        tlen = (title_t - 13) // 2 if title_t else 0
        j = url_pos + ulen
        url = b[url_pos:j].decode("utf-8", errors="replace")
        title = b[j:j + tlen].decode("utf-8", errors="replace") if j + tlen <= len(b) else None
        j += tlen
        try:
            vals = []
            for st in types[3:6]:
                v, j = _int_value(b, j, st)
                vals.append(v)
        except KeyError:
            continue
        vc, tc, lvt = vals
        dt = webkit_to_datetime(lvt) if lvt and lvt > 0 else None
        if dt is None or not (1995 <= dt.year <= 2100):
            continue
        return {"url": url, "title": title, "visit_count": vc, "typed_count": tc,
                "last_visit_utc": iso(dt)}
    return None


def _scan(data: bytes, start: int, end: int, where: str, found: dict) -> None:
    for m in URL_ASCII.finditer(data, start, end):
        u = _clean(m.group().decode("ascii", errors="ignore"))
        if not u:
            continue
        rec = carve_url_record(data, m.start())
        key = rec["url"] if rec else u
        cur = found.get(key)
        if cur is None or (rec and not cur.get("last_visit_utc")):
            found[key] = {"where": where, "offset": m.start(), "url": key, **(rec or {})}


def _live_urls(working_history: Path) -> set[str] | None:
    if not working_history.exists():
        return None
    try:
        con = open_sqlite(working_history)
        try:
            return {r[0] for r in con.execute("SELECT url FROM urls")}
        finally:
            con.close()
    except Exception:
        return None


def _host(u: str) -> str:
    return u.split("://", 1)[-1].split("/", 1)[0].split("?", 1)[0].lower()


def carve_history(evidence_profile: Path, live: set[str] | None) -> dict:
    found: dict[str, dict] = {}
    scanned = []
    live_checked = live is not None
    hist = evidence_profile / "History"
    if hist.exists():
        data = hist.read_bytes()
        regs = unused_regions(data)
        for where, s, e in regs:
            _scan(data, s, e, where, found)
        scanned.append({"file": "History", "bytes": len(data), "unused_bytes": sum(e - s for _, s, e in regs),
                        "nonzero_unused_bytes": sum((e - s) - data[s:e].count(0) for _, s, e in regs)})
    for name, where in (("History-journal", "rollback journal"), ("History-wal", "write-ahead log")):
        f = evidence_profile / name
        if f.exists() and f.stat().st_size:
            data = f.read_bytes()
            _scan(data, 0, len(data), where, found)
            scanned.append({"file": name, "bytes": len(data)})
    deleted, older, fragments = [], 0, 0
    live = live or set()
    full = {r["url"] for r in found.values() if r.get("last_visit_utc")} | live
    by_host: dict[str, list[str]] = {}
    for u in full:
        by_host.setdefault(_host(u), []).append(u)
    for rec in found.values():
        u = rec["url"]
        if u in live:
            older += 1
            continue
        if not rec.get("last_visit_utc"):
            # A bare URL hit that is a cut-off or run-on copy of a URL we already know
            # (e.g. ".../page?q=5Title" = URL followed by the row's title) is not a new deletion.
            k = next((k for k in by_host.get(_host(u), ()) if k != u and (u.startswith(k) or k.startswith(u))), None)
            if k is not None:
                if k in live:
                    older += 1
                else:
                    fragments += 1
                continue
        deleted.append(rec)
    deleted.sort(key=lambda r: (r.get("last_visit_utc") or "~", r["url"]))
    return {"scanned": scanned, "deleted": deleted, "older_copies_of_live_rows": older,
            "duplicate_fragments": fragments, "live_checked": live_checked}


# ------------------------------------------------------------------------------- case entry
def run(case: Case) -> dict:
    out = {"browsers": {}}
    rows = []
    for b in BROWSERS:
        ev = case.evidence_dir / b
        if not ev.is_dir():
            continue
        for prof in sorted(p for p in ev.iterdir() if p.is_dir()):
            live = _live_urls(case.working_dir / b / prof.name / "History")
            res = carve_history(prof, live)
            res["cleared"] = clear_info(prof)
            out["browsers"].setdefault(b, {})[prof.name] = res
            for r in res["deleted"]:
                rows.append({"browser": b, "profile": prof.name, "status": "deleted", **r})
    js = case.out("analysis") / "deleted_history.json"
    js.write_text(json.dumps(out, indent=2), encoding="utf-8")
    csvp = case.out("analysis") / "deleted_history.csv"
    with open(csvp, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    case.custody.log("deleted_history", target=str(js), details={
        "deleted_urls": {b: sum(len(p["deleted"]) for p in v.values()) for b, v in out["browsers"].items()},
        "last_cleared": {f"{b}/{n}": p["cleared"].get("last_cleared_utc")
                         for b, v in out["browsers"].items() for n, p in v.items()},
        "sha256": sha256_file(js), "csv_sha256": sha256_file(csvp)})
    return out


# ------------------------------------------------------------------------------- where was it found
def _load(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def evidence_matrix(case: Case) -> dict | None:
    """For each examiner keyword (e.g. a marker in the test pages that were later deleted), where
    it can still be found, per browser: live History, History free space, other profile files,
    memory; and on the disk image (unallocated space and slack, not tied to a browser)."""
    a, m, dk = case.out("analysis"), case.out("memory"), case.out("disk")
    ks, mem, disk, dh = (_load(a / "keyword_summary.json"), _load(m / "memory_summary.json"),
                         _load(dk / "disk_summary.json"), _load(a / "deleted_history.json"))
    mem_kw = (mem.get("keywords") or {}) if isinstance(mem.get("keywords"), dict) else {}
    keywords = list(dict.fromkeys((ks.get("keywords") or []) + (mem_kw.get("keywords") or [])
                                  + (disk.get("keywords") or [])))
    if not keywords:
        return None
    prof_hits: dict[tuple[str, str], int] = {}
    kcsv = a / "keyword_hits.csv"
    if kcsv.exists():
        with open(kcsv, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if r.get("file", "").replace("\\", "/") in ("History", "History-journal", "History-wal"):
                    continue                     # counted in the History columns
                k = (r.get("browser"), r.get("keyword"))
                prof_hits[k] = prof_hits.get(k, 0) + 1
    rows = []
    for kw in keywords:
        low = kw.lower()
        row = {"keyword": kw, "browsers": {}, "disk": None}
        for b in BROWSERS:
            live = 0
            for prof in sorted((case.working_dir / b).glob("*/History")):
                try:
                    con = open_sqlite(prof)
                    try:
                        live += con.execute("SELECT COUNT(*) FROM urls WHERE instr(lower(url), ?) "
                                            "OR instr(lower(coalesce(title, '')), ?)", (low, low)).fetchone()[0]
                    finally:
                        con.close()
                except Exception:
                    pass
            freed = sum(1 for p in ((dh.get("browsers") or {}).get(b) or {}).values() for x in p.get("deleted") or []
                        if low in (x.get("url") or "").lower() or low in (x.get("title") or "").lower())
            memn = ((mem_kw.get("matches") or {}).get(b) or {}).get(kw) if mem.get("status") == "ran" else None
            row["browsers"][b] = {"live_history": live, "history_free_space": freed,
                                  "other_profile_files": prof_hits.get((b, kw), 0) if ks else None,
                                  "memory": memn}
        if disk.get("status") == "ran":
            un = sum(((s.get("keywords") or {}).get("matches") or {}).get(kw, 0)
                     for s in (disk.get("unallocated") or {}).values())
            sl = sum(((s.get("keywords") or {}).get("matches") or {}).get(kw, 0)
                     for s in (disk.get("slack") or {}).values())
            carved = [x for s in (disk.get("unallocated") or {}).values() for x in s.get("history_rows_list") or []
                      if low in (x.get("url") or "").lower() or low in (x.get("title") or "").lower()]
            row["disk"] = {"keyword_in": kw in (disk.get("keywords") or []), "unallocated": un, "slack": sl,
                           "history_rows": carved[:20]}
        rows.append(row)
    return {"rows": rows, "memory_ran": mem.get("status") == "ran", "disk_ran": disk.get("status") == "ran"}
