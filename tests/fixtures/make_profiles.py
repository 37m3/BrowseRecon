"""Build synthetic Chrome and Edge profiles using (a subset of) the real Chromium schemas.

No real browsing data is used. Run directly to create a demo tree:
    python tests/fixtures/make_profiles.py <out_dir>
which produces <out_dir>/Users/demo/AppData/Local/{Google/Chrome,Microsoft/Edge}/User Data/...
"""
from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))
from browserecon.timeutil import datetime_to_webkit  # noqa: E402

BASE = datetime(2026, 11, 20, 9, 0, tzinfo=timezone.utc)


def wk(minutes: int) -> int:
    return datetime_to_webkit(BASE + timedelta(minutes=minutes))


def _db(path: Path, ddl: list[str], rows: dict[str, list[tuple]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    for stmt in ddl:
        con.execute(stmt)
    for table, data in rows.items():
        for row in data:
            con.execute(f"INSERT INTO {table} VALUES ({','.join('?' * len(row))})", row)
    con.commit()
    con.close()


def make_profile(prof: Path, browser: str, sites: list[str], n_cookies: int, n_downloads: int,
                 n_autofill: int, n_bookmarks: int, extensions: list[tuple[str, str, str]],
                 offset_min: int = 0, ext_settings: dict | None = None) -> None:
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "Preferences").write_text(json.dumps({"profile": {"name": "Person 1"}}), encoding="utf-8")

    urls, visits = [], []
    vid = 1
    for i, site in enumerate(sites, start=1):
        vc = (i % 3) + 1
        urls.append((i, site, f"Title {i}", vc, i % 2, wk(offset_min + i * 10), 0))
        for k in range(vc):
            visits.append((vid, i, wk(offset_min + i * 10 + k), 0, 805306368 + (1 if k == 0 else 0)))
            vid += 1
    downloads = [(d, f"C:\\Users\\demo\\Downloads\\file{d}.zip", 1000 * d, wk(offset_min + 300 + d),
                  wk(offset_min + 301 + d), sites[d % len(sites)]) for d in range(1, n_downloads + 1)]
    _db(prof / "History", [
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER "
        "DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER, hidden INTEGER DEFAULT 0)",
        "CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, from_visit INTEGER, "
        "transition INTEGER)",
        "CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path LONGVARCHAR, total_bytes INTEGER, "
        "start_time INTEGER, end_time INTEGER, tab_url VARCHAR)",
        "CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url LONGVARCHAR)",
        "CREATE TABLE keyword_search_terms(keyword_id INTEGER NOT NULL, url_id INTEGER NOT NULL, "
        "term LONGVARCHAR NOT NULL, normalized_term LONGVARCHAR NOT NULL)",
    ], {"urls": urls, "visits": visits, "downloads": downloads,
        "keyword_search_terms": [(2, 1, f"{browser} search term", f"{browser} search term")],
        "downloads_url_chains": [(d[0], 0, d[5]) for d in downloads]})

    cookies = [(wk(offset_min + c), f".site{c % 5}.example", f"cookie{c}", wk(offset_min + 99999))
               for c in range(n_cookies)]
    _db(prof / "Network" / "Cookies", [
        "CREATE TABLE cookies(creation_utc INTEGER, host_key TEXT, name TEXT, expires_utc INTEGER)",
    ], {"cookies": cookies})

    epoch = int(BASE.timestamp())
    _db(prof / "Web Data", [
        "CREATE TABLE autofill(name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER, "
        "date_last_used INTEGER, count INTEGER)",
        "CREATE TABLE addresses(guid VARCHAR PRIMARY KEY)",
    ], {"autofill": [(f"field{a}", f"value{a}", f"value{a}", epoch + a * 60, epoch + a * 60, 1)
                     for a in range(n_autofill)], "addresses": [("g1",)]})

    _db(prof / "Login Data", ["CREATE TABLE logins(origin_url VARCHAR, username_value VARCHAR)"],
        {"logins": [("https://login.example", "demo")]})
    _db(prof / "Top Sites", ["CREATE TABLE top_sites(url LONGVARCHAR, url_rank INTEGER)"],
        {"top_sites": [(s, r) for r, s in enumerate(sites[:4])]})

    children = [{"type": "url", "name": f"BM {b}", "url": sites[b % len(sites)],
                 "date_added": str(wk(offset_min + 500 + b))} for b in range(n_bookmarks)]
    (prof / "Bookmarks").write_text(json.dumps({"roots": {
        "bookmark_bar": {"type": "folder", "name": "Bookmarks bar", "children": children},
        "other": {"type": "folder", "name": "Other", "children": []},
        "synced": {"type": "folder", "name": "Mobile", "children": []}}, "version": 1}), encoding="utf-8")

    cache = prof / "Cache" / "Cache_Data"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "index").write_bytes(b"\x00" * 16)
    for c in range(len(sites)):
        (cache / f"{c:016x}_0").write_bytes(b"cache entry " + sites[c].encode())

    sess = prof / "Sessions"
    sess.mkdir(exist_ok=True)
    (sess / "Session_13370000000000001").write_bytes(b"SNSS" + b"\x00" * 8)
    (sess / "Tabs_13370000000000001").write_bytes(b"SNSS" + b"\x00" * 8)

    for ext_id, name, ver in extensions:
        d = prof / "Extensions" / ext_id / f"{ver}_0"
        d.mkdir(parents=True, exist_ok=True)
        (d / "manifest.json").write_text(json.dumps({"name": name, "version": ver}), encoding="utf-8")

    if ext_settings is not None:
        (prof / "Secure Preferences").write_text(json.dumps(
            {"extensions": {"settings": ext_settings}}), encoding="utf-8")

    if browser == "edge":
        _db(prof / "Collections" / "collectionsSQLite", [
            "CREATE TABLE collections(id TEXT, title TEXT)",
            "CREATE TABLE items(id TEXT, title TEXT, source TEXT)"],
            {"collections": [("c1", "Research")], "items": [("i1", "Item", sites[0]), ("i2", "Item 2", sites[1])]})


def make_tree(root: Path) -> Path:
    la = root / "Users" / "demo" / "AppData" / "Local"
    chrome_ud = la / "Google" / "Chrome" / "User Data"
    edge_ud = la / "Microsoft" / "Edge" / "User Data"
    chrome_sites = [f"https://www.chrome-site{i}.example/page" for i in range(1, 9)]
    edge_sites = [f"https://www.edge-site{i}.example/page" for i in range(1, 6)]
    pdf = "mhjfbmdgcfjbbpaeojofohoefgiehjai"   # PDF viewer: component, no Extensions folder
    make_profile(chrome_ud / "Default", "chrome", chrome_sites, 12, 3, 4, 5,
                 [("aapocclcgogkmnckokdopfmhonfmgoek", "Slides", "0.10")],
                 ext_settings={
                     "aapocclcgogkmnckokdopfmhonfmgoek": {"location": 6, "from_webstore": True,
                         "was_installed_by_default": True, "first_install_time": "13370000000000000"},
                     pdf: {"location": 5, "manifest": {"name": "Chrome PDF Viewer", "version": "1"},
                           "first_install_time": "13370000000000000"}})
    make_profile(edge_ud / "Default", "edge", edge_sites, 7, 1, 2, 2,
                 [("jmjflgjpcpepeafmmgdpfkogkghcpiha", "Edge relevant text changes", "1.2.0"),
                  ("odfafepnkmbhccpbejgmiehpchacaeak", "uBlock Origin", "1.60.0")], offset_min=45,
                 ext_settings={
                     "jmjflgjpcpepeafmmgdpfkogkghcpiha": {"location": 10, "was_installed_by_default": True,
                                                          "first_install_time": "13370000000000000"},
                     "odfafepnkmbhccpbejgmiehpchacaeak": {"location": 1, "from_webstore": True,
                         "was_installed_by_default": False, "first_install_time": "13370001800000000"},
                     pdf: {"location": 5, "manifest": {"name": "Microsoft Edge PDF Viewer"},
                           "first_install_time": "13370000000000000"},
                     "cjneempfhkonkkbcmnfdibgobmhbagaj": {"disable_reasons": [8192]}})
    for ud, names in ((chrome_ud, {"Default": "Person 1"}), (edge_ud, {"Default": "Profile 1"})):
        (ud / "Local State").write_text(json.dumps({"profile": {"info_cache": {
            k: {"name": v} for k, v in names.items()}}}), encoding="utf-8")
    return la


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "demo_evidence")
    print(make_tree(out))
