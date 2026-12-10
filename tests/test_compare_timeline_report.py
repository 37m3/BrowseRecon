from browserecon.acquisition import acquire
from browserecon.compare import build_comparison, format_table
from browserecon.discovery import discover
from browserecon.report.render import render
from browserecon.timeline import build_timeline


def _acquired(case, source_tree):
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    return case


def test_comparison_counts(case, source_tree):
    rows = {r["artifact"]: r for r in build_comparison(_acquired(case, source_tree))["rows"]}
    assert (rows["history"]["chrome_count"], rows["history"]["edge_count"]) == (8, 5)
    # visit_count = (i % 3) + 1 for i = 1..n
    assert rows["visits"]["chrome_count"] == sum((i % 3) + 1 for i in range(1, 9))
    assert rows["downloads"]["chrome_count"] == 3 and rows["downloads"]["edge_count"] == 1
    assert rows["cookies"]["chrome_count"] == 12 and rows["cookies"]["edge_count"] == 7
    assert rows["cookies"]["chrome_path"].endswith(r"Network\Cookies")
    assert rows["cache"]["chrome_count"] == 8                      # index file excluded
    assert rows["autofill"]["edge_count"] == 2
    assert rows["bookmarks"]["chrome_count"] == 5
    assert rows["sessions"]["edge_count"] == 2
    assert rows["extensions"]["edge_count"] == 3                   # residual entry excluded
    assert rows["extensions"]["chrome_count"] == 2
    assert next(iter(rows["extensions"]["edge_profiles"].values()))["extra"] == {"user_installed": 1, "built_in": 2}
    assert rows["collections"]["chrome_path"] == "n/a" and rows["collections"]["edge_count"] == 2
    assert rows["search_terms"]["chrome_count"] == 1 and rows["search_terms"]["edge_count"] == 1
    assert rows["history"]["edge_path"].startswith(r"%LOCALAPPDATA%\Microsoft\Edge")
    assert "Edge only" in format_table(build_comparison(case))


def test_counting_does_not_modify_evidence(case, source_tree):
    from browserecon.acquisition import verify_evidence
    _acquired(case, source_tree)
    build_comparison(case); build_timeline(case)
    assert verify_evidence(case)["mismatched"] == []


def test_timeline_sorted_and_both_browsers(case, source_tree):
    events = build_timeline(_acquired(case, source_tree))
    assert events == sorted(events, key=lambda e: e["utc"])
    assert {e["browser"] for e in events} == {"chrome", "edge"}
    assert {"visit", "download", "cookie_created", "autofill", "bookmark_added", "search"} \
        <= {e["event"] for e in events}


def test_timeline_search_terms_and_transitions(case, source_tree):
    events = build_timeline(_acquired(case, source_tree))
    searches = [e for e in events if e["event"] == "search"]
    assert {e["title"] for e in searches} == {"chrome search term", "edge search term"}
    assert all(e["url"] and e["detail"].startswith("searched for: ") for e in searches)
    visits = [e for e in events if e["event"] == "visit"]
    assert visits and all("transition=" not in e["detail"] for e in visits)
    # fixture: first visit = TYPED (1), the rest LINK (0); CHAIN_START/END qualifiers hidden
    assert any(e["detail"].startswith("how=TYPED (typed in the address bar)") for e in visits)
    assert any(e["detail"].startswith("how=LINK (clicked a link)") for e in visits)


def test_describe_transition():
    from browserecon.timeline import describe_transition
    assert describe_transition(0x02000001) == "TYPED (typed in the address bar) +FROM_ADDRESS_BAR"
    assert describe_transition(0x30000007) == "FORM_SUBMIT (submitted a form)"
    assert describe_transition(0x81000000).startswith("LINK (clicked a link) +FORWARD_BACK,SERVER_REDIRECT")
    assert describe_transition(-2147483648 | 8) == "RELOAD (reloaded the page) +SERVER_REDIRECT"
    assert describe_transition(None) == "unknown"


def test_report_renders(case, source_tree):
    _acquired(case, source_tree)
    build_comparison(case); build_timeline(case)
    html = render(case).read_text(encoding="utf-8")
    for s in ("TEST-001", "Test Examiner", "Network\\Cookies", "Collections (Edge only)",
              "Hash chain verified", "Not run"):
        assert s in html
    assert "<script>alert" not in html


def test_extension_install_in_timeline_and_report(case, source_tree):
    events = build_timeline(_acquired(case, source_tree))
    ext = [e for e in events if e["event"] == "extension_installed"]
    ublock = [e for e in ext if e["title"] == "uBlock Origin"]
    assert len(ublock) == 1 and "category=user-installed" in ublock[0]["detail"]
    assert not any("cjneempfhkonkkbcmnfdibgobmhbagaj" in (e["url"] or "") for e in ext)
    build_comparison(case)
    html = render(case).read_text(encoding="utf-8")
    assert "built in vs added" in html and "user-installed" in html


def test_partial_counts_are_flagged(case, source_tree):
    """One of two Chrome profiles has an unreadable History: total is partial, no difference given."""
    import shutil
    from browserecon.acquisition import acquire
    from browserecon.compare import build_comparison
    from browserecon.discovery import discover
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    first = next(p for p in (case.working_dir / "chrome").iterdir() if p.is_dir())
    bad = first.parent / "demo_Profile 2"
    shutil.copytree(first, bad)
    (bad / "History").write_bytes(b"this is not a SQLite database" * 100)
    rows = {r["artifact"]: r for r in build_comparison(case)["rows"]}
    v = rows["visits"]
    assert v["chrome_partial"] is True and v["chrome_coverage"].startswith("1 of 2 profiles counted")
    assert v["difference"] is None and "partial" in v["difference_note"]
    assert v["edge_partial"] is False and v["edge_coverage"] == "1 of 1 profiles counted"
    assert rows["cookies"]["chrome_partial"] is False      # Cookies still readable in both
