"""Deleted / cleared history: SQLite free-space carving of History and Preferences clear time."""
import json
import shutil
import sqlite3
from datetime import datetime, timezone

from browserecon import deleted_history as dh
from browserecon.acquisition import acquire
from browserecon.compare import build_comparison
from browserecon.discovery import discover
from browserecon.timeline import build_timeline
from browserecon.timeutil import datetime_to_webkit

T0 = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
DDL = ("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER "
       "DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER, hidden INTEGER DEFAULT 0)")


def _url(i):
    return f"https://site{i}.example.com/page?q={i}"


def _history(path, n=299, delete=(5, 77, 150), delete_above=250):
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = OFF")
    con.execute(DDL)
    t = datetime_to_webkit(T0)
    for i in range(1, n + 1):
        con.execute("INSERT INTO urls VALUES (NULL, ?, ?, ?, ?, ?, 0)",
                    (_url(i), f"Title {i}", i % 5 + 1, i % 2, t + i * 60_000_000))
    con.commit()
    con.execute(f"DELETE FROM urls WHERE id IN ({','.join(map(str, delete))}) OR id > {delete_above}")
    con.commit()
    con.close()


def test_carve_recovers_deleted_rows_only(tmp_path):
    prof = tmp_path / "Default"
    prof.mkdir()
    _history(prof / "History")
    live = {_url(i) for i in range(1, 251) if i not in (5, 77, 150)}
    res = dh.carve_history(prof, live)
    got = {r["url"]: r for r in res["deleted"]}
    deleted = {_url(i) for i in [5, 77, 150] + list(range(251, 300))}
    assert got and set(got) <= deleted                    # no live URL and no run-on fragment listed
    for i in (5, 77, 150):                                 # single deleted rows inside live pages
        r = got[_url(i)]
        assert r["title"] == f"Title {i}" and r["visit_count"] == i % 5 + 1 and r["typed_count"] == i % 2
        assert r["last_visit_utc"] == f"2026-12-01T{10 + i // 60:02d}:{i % 60:02d}:00.000Z"


def test_unused_regions_empty_db(tmp_path):
    p = tmp_path / "x.db"
    sqlite3.connect(p).execute(DDL).connection.commit()
    regs = dh.unused_regions(p.read_bytes())
    assert all(s < e for _, s, e in regs)
    assert dh.unused_regions(b"not sqlite") == []


def test_clear_info(tmp_path):
    t = datetime_to_webkit(datetime(2026, 12, 9, 22, 15, tzinfo=timezone.utc))
    (tmp_path / "Preferences").write_text(json.dumps({"browser": {
        "last_clear_browsing_data_time": str(t),
        "clear_data": {"browsing_history": True, "cookies": False, "cache": True, "time_period": 4}}}))
    c = dh.clear_info(tmp_path)
    assert c["last_cleared_utc"] == "2026-12-09T22:15:00.000Z"
    assert c["boxes_ticked"] == ["browsing history", "cached images and files"] and c["time_period"] == "all time"
    (tmp_path / "Preferences").write_text("{}")
    assert dh.clear_info(tmp_path)["last_cleared_utc"] is None


def test_case_run_timeline_report_export(case, source_tree):
    from browserecon.export import export_case
    from browserecon.report.render import render
    prof = next(source_tree.rglob("Google/Chrome/User Data/Default"))
    (prof / "History").unlink()
    _history(prof / "History")
    prefs = json.loads((prof / "Preferences").read_text())
    prefs["browser"] = {"last_clear_browsing_data_time": str(datetime_to_webkit(T0.replace(hour=15))),
                        "clear_data": {"browsing_history": True, "time_period": 4}}
    (prof / "Preferences").write_text(json.dumps(prefs))
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    build_comparison(case)
    out = dh.run(case)
    chrome = out["browsers"]["chrome"]["demo_Default"]
    assert _url(77) in {r["url"] for r in chrome["deleted"]}
    assert chrome["cleared"]["last_cleared_utc"] == "2026-12-01T15:00:00.000Z"
    assert all(r["deleted"] == [] for r in out["browsers"]["edge"].values())
    tl = build_timeline(case)
    assert any(e["event"] == "deleted_visit" and e["url"] == _url(77) for e in tl)
    assert any(e["event"] == "history_cleared" and e["browser"] == "chrome" for e in tl)
    from browserecon.search import search_profiles
    search_profiles(case, ["site77.example", "site10.example"])
    from browserecon.deleted_history import evidence_matrix
    em = {r["keyword"]: r for r in evidence_matrix(case)["rows"]}
    assert em["site77.example"]["browsers"]["chrome"]["live_history"] == 0
    assert em["site77.example"]["browsers"]["chrome"]["history_free_space"] == 1
    assert em["site10.example"]["browsers"]["chrome"]["live_history"] == 1
    html = render(case).read_text(encoding="utf-8")
    assert "Where each searched-for item can still be found" in html
    assert "site77.example&#34; can still be found in: Chrome: History free space" in html or \
           'site77.example" can still be found in: Chrome: History free space' in html
    assert "7. Deleted and cleared history" in html and "Deleted or cleared history" in html
    assert "Clear browsing data&#34; was last used on 1 Dec 2026, 15:00 UTC" in html or \
           "Clear browsing data\" was last used on 1 Dec 2026, 15:00 UTC" in html
    from openpyxl import load_workbook
    wb = load_workbook(export_case(case, ("xlsx",))["files"]["xlsx"]["path"])
    assert "Deleted history" in wb.sheetnames and "History cleared" in wb.sheetnames and "Where found" in wb.sheetnames


def test_findings_wiped_free_space():
    from browserecon.report.findings import build_findings
    d = {"deleted_history": {"browsers": {"chrome": {"Default": {
        "cleared": {"found": True, "last_cleared_utc": None}, "deleted": [], "older_copies_of_live_rows": 0,
        "scanned": [{"file": "History", "bytes": 212992, "unused_bytes": 196858, "nonzero_unused_bytes": 53}]}}}}}
    card = next(c for c in build_findings(d, [])["cards"] if c["title"] == "Deleted or cleared history")
    assert "wiped (196,805 of 196,858 unused bytes are zero)" in card["items"][0]["text"]
