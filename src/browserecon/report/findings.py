"""Plain-language "Findings" for the first tab of the report.

Everything here is derived from the same case files the technical sections use; nothing new is
measured. The aim is a page a non-specialist can read in a minute: what happened, in which
browser, when, and whether the evidence can be trusted. Each finding links to the technical
section that backs it.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime
from urllib.parse import urlsplit

BROWSER_NAME = {"chrome": "Chrome", "edge": "Edge"}

FILE_WORDS = {
    "History": "browsing history",
    "Web Data": "saved form entries (Web Data)",
    "Cookies": "cookies",
    "Login Data": "saved logins",
    "Bookmarks": "bookmarks",
    "Preferences": "browser settings",
    "Secure Preferences": "browser settings",
    "Top Sites": "most-visited sites",
}

CARD_ICONS = {'AI chatbot use': '🤖',
    'What was searched for': '🔍',
    'Websites visited': '🌐',
    'Downloads': '📥',
    'Browser add-ons installed by someone': '🧩',
    'Words searched for by the examiner': '🔎',
    'Computer memory (RAM) - SYNTHETIC DEMO': '🧪',
    'Computer memory (RAM)': '🧠',
    'Deleted browser files (disk image)': '💽',
    'Saved passwords': '🔑',
    'Deleted or cleared history': '🗑️'}

_PROMPT_RE = re.compile(r'"prompt"\s*:\s*"((?:[^"\\]|\\.){5,400})')


def when(utc: str | None) -> str:
    """'2026-12-10T02:04:35.000Z' -> '10 Dec 2026, 02:04 UTC'."""
    if not utc:
        return "unknown time"
    try:
        dt = datetime.fromisoformat(utc.replace("Z", "+00:00"))
    except ValueError:
        return utc
    return f"{dt.day} {dt:%b %Y, %H:%M} UTC"


def _bname(key: str) -> str:
    """'edge/Default' or 'edge' -> 'Edge' (plus the profile if it is not Default)."""
    b, _, prof = key.partition("/")
    name = BROWSER_NAME.get(b, b)
    return f"{name} ({prof})" if prof and prof not in ("Default", "demo_Default") else name


def _plural(n: int, word: str, plural: str | None = None) -> str:
    return f"{n:,} {word if n == 1 else (plural or word + 's')}"


def _file_words(f: str) -> str:
    base = f.replace("\\", "/").rsplit("/", 1)[-1]
    return FILE_WORDS.get(base, f)


def _dedupe_texts(texts: list[str]) -> list[str]:
    """Drop empty strings and any text that is the start of a longer one (cut-off copies)."""
    uniq = sorted({t.strip() for t in texts if t and t.strip()}, key=len, reverse=True)
    out: list[str] = []
    for t in uniq:
        if not any(o.startswith(t) for o in out):
            out.append(t)
    return out


def _host(url: str | None) -> str | None:
    if not url or not url.startswith(("http://", "https://")):
        return None
    h = urlsplit(url).hostname or ""
    return h[4:] if h.startswith("www.") else h or None


def _integrity(d: dict) -> dict:
    verify, sound = d.get("verify"), d.get("soundness") or {}
    summ = sound.get("summary", {})
    problems = [f"{i['criterion']} (check {i['id']})" for i in sound.get("items", [])
                if i.get("status") in ("warn", "fail")]
    lines = []
    ok = True
    if verify:
        if not verify.get("mismatched") and not verify.get("missing"):
            lines.append(f"All {verify.get('verified', 0):,} copied files still match the fingerprints "
                         f"(SHA-256 hashes) taken when they were collected, so nothing has been changed.")
        else:
            ok = False
            lines.append(f"{len(verify.get('mismatched', []))} file(s) no longer match their fingerprint and "
                         f"{len(verify.get('missing', []))} are missing. Treat this evidence with caution.")
    else:
        lines.append("The evidence has not been re-checked yet (run browserecon verify).")
    if d.get("chain_ok"):
        lines.append("The log of every step taken is intact: no entry has been edited or removed.")
    else:
        ok = False
        lines.append("The log of steps taken has been altered or is incomplete.")
    if summ:
        lines.append(f"Forensic good-practice checks: {summ.get('pass', 0)} passed"
                     + (f", {summ['design']} more met by the tool's design" if summ.get("design") else "")
                     + (f", {_plural(summ['warn'], 'needs', 'need')} a closer look" if summ.get("warn") else "")
                     + (f", {summ.get('fail', 0)} failed" if summ.get("fail") else "") + ".")
    if summ.get("fail"):
        ok = False
    return {"ok": ok, "lines": lines, "problems": problems}


def build_findings(d: dict, timeline: list[dict]) -> dict:
    """d is the report context from render.gather(); timeline is the full (untruncated) list."""
    cards: list[dict] = []
    comparison = d.get("comparison") or {}
    rows = {r["artifact"]: r for r in comparison.get("rows", [])}
    browsers = [b for b in ("chrome", "edge")
                if any(p.get("browser") == b for p in (d.get("acquisition") or {}).get("profiles", []))]
    if not browsers:
        browsers = ["chrome", "edge"]

    # --- AI chatbots -------------------------------------------------------------------------
    ai_items: list[dict] = []
    ai = (d.get("aichat") or {}).get("profiles", {})
    for bp, entry in ai.items():
        s = entry.get("summary", {})
        if not s.get("services"):
            continue
        convs = entry.get("conversations", [])
        firsts = [h.get("utc") for h in entry.get("history", []) if h.get("utc")] + \
                 [c.get("first_utc") for c in convs if c.get("first_utc")]
        first = min(firsts) if firsts else None
        ai_items.append({"browser": bp.split("/")[0], "text":
            f"{_bname(bp)} was used to visit {', '.join(s['services'])}: "
            f"{_plural(s.get('visits', 0), 'page visit')}, {_plural(s.get('conversations', 0), 'conversation')}"
            + (f", first visit on {when(first)}" if first else "") + "."})
        for t in _dedupe_texts([x.get("text", "") for x in entry.get("typed_text", [])]):
            src = next(x for x in entry["typed_text"] if x.get("text", "").strip() == t)
            ai_items.append({"browser": bp.split("/")[0], "quote": t, "text":
                f"Typed into {src.get('service') or src.get('domain')} in {_bname(bp)} on "
                f"{when(src.get('created_utc'))} (recovered from the browser's saved form entries):"})
    mem = d.get("memory") or {}
    mem_kw = (mem.get("keywords") or {}) if mem.get("status") == "ran" else {}
    by_browser: dict[str, list[str]] = {}
    for h in mem_kw.get("hits", []):
        by_browser.setdefault(h.get("browser", "?"), []).extend(_PROMPT_RE.findall(h.get("context", "")))
    for b, texts in by_browser.items():
        for t in _dedupe_texts([x.encode().decode("unicode_escape", "ignore") if "\\" in x else x
                                for x in texts]):
            ai_items.append({"browser": b, "quote": t, "text":
                ("SYNTHETIC DEMO DATA (made-up memory image, not a real capture): " if mem.get("synthetic") else "")
                + f"A chatbot prompt sent from {_bname(b)} was found in the computer's memory (RAM):"})
    if ai_items:
        cards.append({"title": "AI chatbot use", "ref": "#aichat", "items": ai_items})
    elif ai:
        cards.append({"title": "AI chatbot use", "ref": "#aichat", "items": [
            {"text": "No use of ChatGPT, Gemini, Claude, Copilot, Perplexity or DeepSeek was found."}]})

    # --- searches ----------------------------------------------------------------------------
    searches = [e for e in timeline if e.get("event") == "search"]
    if searches or "search_terms" in rows:
        items = [{"browser": e["browser"], "quote": e.get("title") or "",
                  "text": f"Searched in {_bname(e['browser'])} on {when(e['utc'])}"
                          + (f" ({_host(e.get('url'))})" if _host(e.get("url")) else "") + ":"}
                 for e in searches[:25]]
        if len(searches) > 25:
            items.append({"text": f"… and {len(searches) - 25} more in the timeline."})
        if not items:
            items = [{"text": "No search terms were found in either browser."}]
        cards.append({"title": "What was searched for", "ref": "#timeline", "items": items})
    elif comparison:
        cards.append({"title": "What was searched for", "ref": "#compare", "items": [{"text":
            "Not checked: this case was analysed with an older BrowseRecon that did not read search terms. "
            "Run browserecon compare on the case again, then rebuild the report."}]})

    # --- browsing ----------------------------------------------------------------------------
    items = []
    for b in browsers:
        visits = [e for e in timeline if e.get("event") == "visit" and e.get("browser") == b]
        if not visits:
            items.append({"browser": b, "text": f"No browsing history was found in {_bname(b)}."})
            continue
        top = Counter(h for e in visits if (h := _host(e.get("url")))).most_common(5)
        typed = sum(1 for e in visits if (e.get("detail") or "").startswith("how=TYPED"))
        items.append({"browser": b, "text":
            f"{_bname(b)}: {_plural(len(visits), 'page visit')} between {when(visits[0]['utc'])} and "
            f"{when(visits[-1]['utc'])}"
            + (f"; {_plural(typed, 'address', 'addresses')} typed in by hand" if typed else "") + "."
            + (" Most visited: " + ", ".join(f"{h} ({n})" for h, n in top) + "." if top else "")})
    cards.append({"title": "Websites visited", "ref": "#timeline", "items": items})

    # --- deleted / cleared history -----------------------------------------------------------
    dh = (d.get("deleted_history") or {}).get("browsers") or {}
    if dh:
        items = []
        for b in browsers:
            for prof, r in (dh.get(b) or {}).items():
                who = _bname(b) + (f" ({prof})" if len(dh.get(b) or {}) > 1 else "")
                c = r.get("cleared") or {}
                if c.get("last_cleared_utc"):
                    ticked = ", ".join(c.get("boxes_ticked") or [])
                    items.append({"browser": b, "text": f"{who}: \"Clear browsing data\" was last used on "
                                  f"{when(c['last_cleared_utc'])}" + (f" (ticked: {ticked}" + (f", range: {c['time_period']}" if c.get("time_period") is not None else "") + ")" if ticked else "") + "."})
                dl = r.get("deleted") or []
                if dl:
                    timed = [x for x in dl if x.get("last_visit_utc")]
                    top = Counter(h for x in dl if (h := _host(x.get("url")))).most_common(3)
                    items.append({"browser": b, "text": f"{who}: {_plural(len(dl), 'deleted history entry', 'deleted history entries')} "
                                  f"recovered from the History file" + (f", {len(timed)} with the page title and last visit time" if timed else "")
                                  + (" (e.g. " + ", ".join(h for h, _ in top) + ")" if top else "") + "."})
                else:
                    h = next((f for f in r.get("scanned") or [] if f.get("file") == "History"), {})
                    unused, nz = h.get("unused_bytes") or 0, h.get("nonzero_unused_bytes") or 0
                    wiped = unused > 4096 and nz < unused * 0.01
                    items.append({"browser": b, "text": f"{who}: no deleted history entries could be recovered"
                                  + (f". The free space inside its History file is wiped ({unused - nz:,} of {unused:,} "
                                     f"unused bytes are zero), so removed entries can only turn up elsewhere: "
                                     f"in unallocated disk space (disk step) or in memory." if wiped else
                                     (" and there is no sign that history was cleared." if not c.get("last_cleared_utc") else "."))})
        for r in (d.get("evidence_matrix") or {}).get("rows") or []:
            parts = []
            for b in browsers:
                x = r["browsers"].get(b) or {}
                where = [w for w, n in (("live history", x.get("live_history")), ("History free space", x.get("history_free_space")),
                                        ("other profile files", x.get("other_profile_files")), ("memory", x.get("memory"))) if n]
                parts.append(f"{_bname(b)}: " + (", ".join(where) if where else "not found"))
            dk = r.get("disk")
            if dk and dk.get("keyword_in"):
                dw = [w for w, n in (("unallocated space", dk.get("unallocated")), ("file slack", dk.get("slack")),
                                     ("rebuilt History rows", len(dk.get("history_rows") or []))) if n]
                parts.append("disk image: " + (", ".join(dw) if dw else "not found"))
            items.append({"text": f"\"{r['keyword']}\" can still be found in: " + "; ".join(parts) + "."})
        items.append({"text": "Recovered entries are pages that were in the history and later removed. Nothing found does "
                              "not prove nothing was deleted: the space may already have been reused."})
        cards.append({"title": "Deleted or cleared history", "ref": "#deleted", "items": items})

    # --- downloads ---------------------------------------------------------------------------
    downloads = [e for e in timeline if e.get("event") == "download"]
    if downloads:
        items = []
        for e in downloads[:15]:
            target = re.search(r"target=(.*?) bytes=", e.get("detail") or "")
            items.append({"browser": e["browser"], "text":
                f"{_bname(e['browser'])} downloaded a file on {when(e['utc'])}"
                + (f", started from a page on {_host(e.get('url'))}" if _host(e.get("url")) else "")
                + (f", saved as {target.group(1)}" if target and target.group(1) not in ("", "None") else "") + "."})
        if len(downloads) > 15:
            items.append({"text": f"… and {len(downloads) - 15} more in the timeline."})
        cards.append({"title": "Downloads", "ref": "#timeline", "items": items})

    # --- extensions added --------------------------------------------------------------------
    added = [(b, prof, e) for b, profs in (comparison.get("extensions") or {}).items()
             for prof, exts in profs.items() for e in exts if e.get("added")]
    if added:
        cards.append({"title": "Browser add-ons installed by someone", "ref": "#compare", "items": [
            {"browser": b, "text": f"{_bname(b)}: “{e.get('name')}” ({e.get('category')}) installed on "
                                   f"{when(e.get('install_time_utc'))}."} for b, prof, e in added]})

    # --- keyword search ----------------------------------------------------------------------
    kw = d.get("keywords") or {}
    if kw or mem_kw:
        items = []
        for k in kw.get("keywords", []):
            hits = [h for h in kw.get("hits", []) if h.get("keyword") == k]
            n = (kw.get("total_matches") or {}).get(k) or len(hits)
            if hits:
                where = sorted({f"{_bname(h['browser'])} {_file_words(h.get('file', ''))}" for h in hits})
                items.append({"text": f"“{k}” was found {_plural(n, 'time')} in the saved browser files: "
                                      f"{'; '.join(where)}."})
            else:
                items.append({"text": f"“{k}” was not found in the saved browser files."})
        for b, counts in (mem_kw.get("matches") or {}).items():
            found = {k: n for k, n in counts.items() if n}
            if found:
                items.append({"browser": b, "text": ("SYNTHETIC DEMO DATA: " if mem.get("synthetic") else "")
                              + f"In {_bname(b)}'s memory (RAM): "
                              + ", ".join(f"“{k}” {_plural(n, 'time')}" for k, n in found.items()) + "."})
        if items:
            cards.append({"title": "Words searched for by the examiner", "ref": "#keywords", "items": items})

    # --- memory and disk ---------------------------------------------------------------------
    if mem.get("status") == "ran":
        items = []
        if mem.get("synthetic"):
            items.append({"text": "SYNTHETIC DEMO DATA: this memory image was made up by BrowseRecon "
                                  "(browserecon memory --demo) to show how the memory step works. It is not a "
                                  "capture of this computer and proves nothing about this case."})
        for b, v in (mem.get("browsers") or {}).items():
            if v.get("examined") == 0 and v.get("not_selected"):
                items.append({"browser": b, "text": f"{_bname(b)}: not examined in this memory run "
                              f"({_plural(v['not_selected'], 'process', 'processes')} left out by choice, "
                              f"e.g. --browser chrome). Run browserecon memory again to include it."})
            elif v.get("examined") == 0:
                items.append({"browser": b, "text": f"{_bname(b)}: no running {_bname(b)} process could be "
                              f"examined in this memory image."})
            else:
                top = ", ".join(d for d, _ in (v.get("top_domains") or [])[:3])
                items.append({"browser": b, "text": f"{_bname(b)}: {_plural(v.get('unique_urls', 0), 'different web address', 'different web addresses')} "
                              f"appear in its memory" + (f" (most common: {top})" if top else "") + "."})
        if any(v.get("examined", 1) for v in (mem.get("browsers") or {}).values()):
            items.append({"text": "These are not all pages that were visited: most are addresses the browser and "
                                  "websites use internally (scripts, settings, standards). Memory can also hold "
                                  "private-window (Incognito / InPrivate) browsing, which is never saved to disk, "
                                  "so the full list is worth checking for sites that are missing from the history."})
        cards.append({"title": "Computer memory (RAM)" + (" - SYNTHETIC DEMO" if mem.get("synthetic") else ""),
                      "ref": "#memory", "items": items})
    disk = d.get("disk") or {}
    if disk.get("status") == "ran":
        cards.append({"title": "Deleted browser files (disk image)", "ref": "#disk", "items": [
            {"browser": b, "text": f"{_bname(b)}: {_plural(n, 'deleted file')} found, "
                                   f"{disk.get('recovered_counts', {}).get(b, 0)} recovered."}
            for b, n in (disk.get("deleted_counts") or {}).items()]})

    # --- saved logins (count only) -----------------------------------------------------------
    logins = rows.get("logins")
    if logins and (logins.get("chrome_count") or logins.get("edge_count")):
        cards.append({"title": "Saved passwords", "ref": "#compare", "items": [
            {"browser": b, "text": f"{_bname(b)} has {_plural(logins.get(f'{b}_count') or 0, 'saved login')}. "
                                   f"Passwords were counted only, never decrypted."}
            for b in browsers if logins.get(f"{b}_count") is not None]})

    for c in cards:
        c["icon"] = CARD_ICONS.get(c["title"], "")
    return {"integrity": _integrity(d), "cards": cards}
