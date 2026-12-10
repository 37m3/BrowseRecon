"""AI chatbot activity (ChatGPT, Gemini, Claude, Copilot, ...) in a browser profile copy.

What a browser keeps on disk about a chatbot conversation:
  History          visits to the site, conversation URLs (which carry the conversation ID) and
                   page titles (ChatGPT titles each conversation after its first prompt)
  Cookies          that a session existed (names only; values are encrypted and not read)
  Local Storage    small key/value data the site saves (LevelDB)
  Session Storage  per-tab data, kept until the tab is closed (LevelDB)
  IndexedDB        the site's own database; some sites cache conversations here (LevelDB)
  Web Data (Edge)  Edge saves what was typed into text fields, with the site and the field
                   label, in autofill_edge_field_values. In testing this held the full ChatGPT
                   prompt ("Chat with ChatGPT" field on chatgpt.com) with the time it was sent.
Chrome does not keep that field data, so for Chrome the prompt text is normally not on disk
and RAM (browserecon memory --keyword) is the other place to look.
"""
from __future__ import annotations

import csv
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .case import Case
from .compare import working_profiles
from .counting import open_sqlite
from .hashing import sha256_file
from .leveldb import is_leveldb_dir, read_dir
from .timeutil import iso, webkit_to_datetime

AI_SITES = {
    # /c/<id> signed in, /uc/<id> signed out, /g/<gpt>/c/<id> custom GPTs
    "chatgpt.com": ("ChatGPT", r"/(?:u?c|g/[^/]+/c)/([0-9a-f-]{16,})"),
    "chat.openai.com": ("ChatGPT", r"/(?:u?c|g/[^/]+/c)/([0-9a-f-]{16,})"),
    "gemini.google.com": ("Gemini", r"/app/([0-9a-f]{8,})"),
    "claude.ai": ("Claude", r"/chat/([0-9a-f-]{16,})"),
    "copilot.microsoft.com": ("Copilot", r"/chats/([A-Za-z0-9_-]{8,})"),
    "www.perplexity.ai": ("Perplexity", r"/search/([A-Za-z0-9._-]{8,})"),
    "chat.deepseek.com": ("DeepSeek", r"/(?:a/)?chat/s/([0-9a-f-]{16,})"),
}
MIN_TEXT = 12          # shortest string kept from a storage value
MAX_TEXT = 400         # characters kept per string


def site_of(host: str) -> str | None:
    host = host.lower().lstrip(".")
    for h in AI_SITES:
        if host == h or host.endswith("." + h):
            return h
    return None


def _strings(value: bytes) -> list[str]:
    """Readable strings in a stored value: UTF-16LE runs and Latin-1/UTF-8 runs."""
    out = []
    for m in re.finditer(rb"(?:[\x20-\x7e\xa0-\xff][\x00]){%d,}" % MIN_TEXT, value):
        out.append(m.group().decode("utf-16-le", errors="ignore"))
    for m in re.finditer(rb"[\x20-\x7e\x80-\xff]{%d,}" % MIN_TEXT, value):
        s = m.group().decode("utf-8", errors="ignore")
        if s and sum(c.isprintable() for c in s) / len(s) > 0.9:
            out.append(s)
    return [s[:MAX_TEXT] for s in dict.fromkeys(out)]


def _decode_ls_key(raw: bytes) -> tuple[str | None, str]:
    """Chromium Local Storage key: b'_' + origin + b'\\x00' + (b'\\x01' latin-1 | b'\\x00' utf-16) + key."""
    if not raw.startswith(b"_") or b"\x00" not in raw:
        return None, raw.decode("latin-1", errors="replace")
    origin, rest = raw[1:].split(b"\x00", 1)
    if rest[:1] == b"\x00":
        key = rest[1:].decode("utf-16-le", errors="replace")
    else:
        key = rest[1:].decode("latin-1", errors="replace")
    return origin.decode("latin-1", errors="replace"), key


def _decode_ls_value(raw: bytes) -> str:
    if raw[:1] == b"\x00":
        return raw[1:].decode("utf-16-le", errors="replace")
    if raw[:1] == b"\x01":
        return raw[1:].decode("latin-1", errors="replace")
    return raw.decode("utf-8", errors="replace")


def _history(prof: Path) -> list[dict]:
    db = prof / "History"
    if not db.exists():
        return []
    con = open_sqlite(db)
    try:
        rows = con.execute("SELECT v.visit_time, u.url, u.title, u.visit_count FROM visits v "
                           "JOIN urls u ON u.id = v.url ORDER BY v.visit_time").fetchall()
    finally:
        con.close()
    out = []
    for t, url, title, count in rows:
        host = urlsplit(url).hostname or ""
        site = site_of(host)
        if not site:
            continue
        m = re.search(AI_SITES[site][1], urlsplit(url).path)
        out.append({"utc": iso(webkit_to_datetime(t)), "service": AI_SITES[site][0], "url": url,
                    "title": title, "visit_count": count, "conversation_id": m.group(1) if m else None})
    return out


def _cookies(prof: Path) -> list[dict]:
    db = prof / "Network" / "Cookies"
    if not db.exists():
        db = prof / "Cookies"
    if not db.exists():
        return []
    con = open_sqlite(db)
    try:
        rows = con.execute("SELECT host_key, name, creation_utc, expires_utc FROM cookies").fetchall()
    finally:
        con.close()
    return [{"host": h, "name": n, "created_utc": iso(webkit_to_datetime(c)),
             "expires_utc": iso(webkit_to_datetime(e)), "service": AI_SITES[site_of(h)][0]}
            for h, n, c, e in rows if site_of(h)]


def _unix_iso(v) -> str | None:
    try:
        v = int(v)
    except (TypeError, ValueError):
        return None
    return iso(datetime.fromtimestamp(v, tz=timezone.utc)) if v > 0 else None


def _typed_text(prof: Path) -> list[dict]:
    """Edge only: text typed into fields on AI sites (Web Data: autofill_edge_field_values)."""
    db = prof / "Web Data"
    if not db.exists():
        return []
    con = open_sqlite(db)
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"autofill_edge_field_values", "autofill_edge_field_client_info"} <= tables:
            return []
        rows = con.execute(
            "SELECT i.domain_value, i.label, v.value, v.count, v.date_created, v.date_last_used "
            "FROM autofill_edge_field_values v JOIN autofill_edge_field_client_info i "
            "ON i.field_id = v.field_id").fetchall()
    finally:
        con.close()
    out = []
    for domain, label, value, count, created, last in rows:
        site = site_of(domain or "")
        if not site:
            continue
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value or "")
        out.append({"service": AI_SITES[site][0], "domain": domain, "field_label": label, "text": text,
                    "count": count, "created_utc": _unix_iso(created), "last_used_utc": _unix_iso(last),
                    "source": "Web Data: autofill_edge_field_values"})
    return sorted(out, key=lambda x: x["created_utc"] or "")


def _local_storage(prof: Path) -> list[dict]:
    d = prof / "Local Storage" / "leveldb"
    if not is_leveldb_dir(d):
        return []
    out = []
    for r in read_dir(d):
        origin, key = _decode_ls_key(r.key)
        host = urlsplit(origin).hostname if origin else None
        if not host or not site_of(host):
            continue
        val = _decode_ls_value(r.value) if r.live else ""
        out.append({"service": AI_SITES[site_of(host)][0], "origin": origin, "key": key,
                    "value_preview": val[:MAX_TEXT], "value_len": len(val), "live": r.live,
                    "seq": r.seq, "file": r.file})
    return out


def _session_storage(prof: Path) -> list[dict]:
    d = prof / "Session Storage"
    if not is_leveldb_dir(d):
        return []
    recs = list(read_dir(d))
    # namespace-<guid>-<origin> -> map id ; map-<id>-<key> -> value (UTF-16LE)
    map_origin: dict[str, str] = {}
    for r in recs:
        k = r.key.decode("latin-1", errors="replace")
        if k.startswith("namespace-") and r.live:
            origin = k[len("namespace-") + 37:] if len(k) > 47 else ""
            map_origin[r.value.decode("latin-1", errors="replace")] = origin
    out = []
    for r in recs:
        k = r.key.decode("latin-1", errors="replace")
        if not k.startswith("map-"):
            continue
        map_id, _, key = k[4:].partition("-")
        origin = map_origin.get(map_id, "")
        host = urlsplit(origin).hostname if origin else None
        if not host or not site_of(host):
            continue
        val = r.value.decode("utf-16-le", errors="replace") if r.live else ""
        out.append({"service": AI_SITES[site_of(host)][0], "origin": origin, "key": key,
                    "value_preview": val[:MAX_TEXT], "value_len": len(val), "live": r.live,
                    "file": r.file})
    return out


def _indexeddb(prof: Path) -> list[dict]:
    root = prof / "IndexedDB"
    if not root.is_dir():
        return []
    out = []
    for d in sorted(root.iterdir()):
        # e.g. https_chatgpt.com_0.indexeddb.leveldb
        m = re.match(r"^(https?)_(.+?)_\d+\.indexeddb\.leveldb$", d.name)
        if not m or not site_of(m.group(2)) or not is_leveldb_dir(d):
            continue
        n = live = 0
        texts: list[str] = []
        for r in read_dir(d):
            n += 1
            live += r.live
            if r.live and len(texts) < 300:
                texts += _strings(r.value)
        blobs = d.with_name(d.name.replace(".leveldb", ".blob"))
        out.append({"service": AI_SITES[site_of(m.group(2))][0], "origin": f"{m.group(1)}://{m.group(2)}",
                    "folder": d.name, "records": n, "live_records": live,
                    "blob_files": sum(1 for p in blobs.rglob("*") if p.is_file()) if blobs.is_dir() else 0,
                    "text_fragments": list(dict.fromkeys(texts))[:300]})
    return out


def analyze(case: Case) -> dict:
    result: dict = {"profiles": {}}
    for browser, dirs in working_profiles(case).items():
        for prof in dirs:
            entry = {"history": _history(prof), "cookies": _cookies(prof),
                     "local_storage": _local_storage(prof), "session_storage": _session_storage(prof),
                     "indexeddb": _indexeddb(prof), "typed_text": _typed_text(prof)}
            convs = {}
            for h in entry["history"]:
                if h["conversation_id"]:
                    c = convs.setdefault(h["conversation_id"], {"service": h["service"], "title": h["title"],
                                                                 "first_utc": h["utc"], "last_utc": h["utc"],
                                                                 "visits": 0, "url": h["url"]})
                    c["visits"] += 1
                    c["last_utc"] = h["utc"]
                    if h["title"]:
                        c["title"] = h["title"]
            entry["conversations"] = [{"conversation_id": k, **v} for k, v in convs.items()]
            entry["summary"] = {
                "services": sorted({x["service"] for k in ("history", "cookies", "local_storage",
                                                           "session_storage", "indexeddb", "typed_text")
                               for x in entry[k]}),
                "typed_prompts": len(entry["typed_text"]),
                "visits": len(entry["history"]), "conversations": len(convs),
                "cookies": len(entry["cookies"]), "local_storage_keys": len(entry["local_storage"]),
                "session_storage_keys": len(entry["session_storage"]),
                "indexeddb_records": sum(x["records"] for x in entry["indexeddb"]),
            }
            result["profiles"][f"{browser}/{prof.name}"] = entry
    out = case.out("analysis")
    jpath = out / "ai_chat.json"
    jpath.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    cpath = out / "ai_conversations.csv"
    with open(cpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["browser_profile", "service", "conversation_id", "title", "first_utc", "last_utc",
                    "visits", "url"])
        for bp, e in result["profiles"].items():
            for c in e["conversations"]:
                w.writerow([bp, c["service"], c["conversation_id"], c["title"], c["first_utc"],
                            c["last_utc"], c["visits"], c["url"]])
    tpath = out / "ai_typed_text.csv"
    with open(tpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["browser_profile", "service", "domain", "field_label", "text", "count",
                    "created_utc", "last_used_utc", "source"])
        for bp, e in result["profiles"].items():
            for t in e["typed_text"]:
                w.writerow([bp, t["service"], t["domain"], t["field_label"], t["text"], t["count"],
                            t["created_utc"], t["last_used_utc"], t["source"]])
    case.custody.log("aichat", target=str(jpath),
                     details={"json_sha256": sha256_file(jpath), "csv_sha256": sha256_file(cpath),
                              "typed_csv_sha256": sha256_file(tpath),
                              "summary": {k: v["summary"] for k, v in result["profiles"].items()}})
    return result

