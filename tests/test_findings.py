"""The plain-language Findings tab."""
from browserecon.acquisition import acquire, verify_evidence
from browserecon.compare import build_comparison
from browserecon.discovery import discover
from browserecon.report.findings import build_findings, when
from browserecon.report.render import render
from browserecon.timeline import build_timeline


def test_findings_tab_in_report(case, source_tree):
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    build_comparison(case); build_timeline(case)
    import json
    (case.out("analysis") / "verify.json").write_text(json.dumps(verify_evidence(case)), encoding="utf-8")
    html = render(case).read_text(encoding="utf-8")
    # the Findings tab is first and selected; the technical report is the second tab
    assert html.index('id="v-find"') < html.index('id="v-full"')
    assert 'id="v-find" class="viewtab" checked' in html
    assert "Findings (plain English)" in html and "Full technical report" in html
    find = html[html.index('<section id="findings">'):html.index('<div id="full-report">')]
    assert "The evidence can be trusted" in find
    assert "still match the fingerprints" in find
    assert "What was searched for" in find and "<blockquote>chrome search term</blockquote>" in find
    assert "Websites visited" in find and "addresses typed in by hand" in find
    assert "uBlock Origin" in find and "Browser add-ons installed by someone" in find
    assert "Downloads" in find
    # export buttons in the header, a CSV button script for the technical tables
    assert 'href="../export/TEST-001_export.xlsx"' in html and 'href="../export/TEST-001_export.zip"' in html
    assert "window.print()" in html and 'id="dlFindings"' in html and "csvbtn" in html


def test_findings_ai_prompts_from_disk_and_ram():
    prompt = "BrowseRecon test prompt alpha: explain how NTFS stores deleted files"
    d = {
        "verify": {"verified": 10, "mismatched": [], "missing": []}, "chain_ok": True,
        "soundness": {"summary": {"pass": 8, "warn": 0, "fail": 0, "design": 2}, "items": []},
        "acquisition": {"profiles": [{"browser": "chrome"}, {"browser": "edge"}]},
        "comparison": {"rows": [], "extensions": {}},
        "aichat": {"profiles": {"edge/Default": {
            "summary": {"services": ["ChatGPT"], "visits": 4, "conversations": 1},
            "conversations": [{"first_utc": "2026-12-10T02:04:37.540Z"}], "history": [],
            "typed_text": [{"service": "ChatGPT", "text": "prompt bravo", "created_utc": "2026-12-10T02:04:35.000Z"}]}}},
        "memory": {"status": "ran", "browsers": {"chrome": {"unique_urls": 975}},
                   "keywords": {"matches": {"chrome": {"test prompt alpha": 3}}, "hits": [
                       {"browser": "chrome", "keyword": "test prompt alpha",
                        "context": f'"logicalSendId":"7f","prompt":"{prompt} in three sentences","restorePath":"/"'},
                       {"browser": "chrome", "keyword": "test prompt alpha",          # cut-off copy: dropped
                        "context": f'Id":"96","prompt":"{prompt} in thr'},
                       {"browser": "chrome", "keyword": "test prompt alpha", "context": "W " + prompt}]}},
    }
    f = build_findings(d, [])
    ai = next(c for c in f["cards"] if c["title"] == "AI chatbot use")
    quotes = [i.get("quote") for i in ai["items"] if i.get("quote")]
    assert quotes == ["prompt bravo", prompt + " in three sentences"]
    assert any("Edge was used to visit ChatGPT" in i["text"] and "10 Dec 2026, 02:04 UTC" in i["text"]
               for i in ai["items"])
    assert any("memory (RAM)" in i["text"] for i in ai["items"])
    assert f["integrity"]["ok"] is True
    mem = next(c for c in f["cards"] if c["title"] == "Computer memory (RAM)")
    assert "975 different web addresses" in mem["items"][0]["text"]
    assert "not all pages that were visited" in mem["items"][-1]["text"]


def test_findings_flags_broken_evidence():
    d = {"verify": {"verified": 9, "mismatched": ["a"], "missing": []}, "chain_ok": False,
         "soundness": {"summary": {"pass": 6, "fail": 1}, "items": [
             {"id": "S3", "criterion": "Evidence matches", "status": "fail", "evidence": "1 mismatched"}]}}
    i = build_findings(d, [])["integrity"]
    assert i["ok"] is False and any("no longer match" in l for l in i["lines"])
    assert i["problems"] == ["Evidence matches (check S3)"]


def test_when():
    assert when("2026-12-10T02:04:35.000Z") == "10 Dec 2026, 02:04 UTC"
    assert when(None) == "unknown time"


def test_findings_memory_browser_not_selected():
    d = {"memory": {"status": "ran", "browsers": {
            "chrome": {"unique_urls": 975, "examined": 10, "not_selected": 0},
            "edge": {"unique_urls": 0, "examined": 0, "not_selected": 21}}}}
    mem = next(c for c in build_findings(d, [])["cards"] if c["title"] == "Computer memory (RAM)")
    chrome, edge = mem["items"][:2]
    assert "975 different web addresses" in chrome["text"]
    assert "not examined in this memory run" in edge["text"] and "21 processes" in edge["text"]
    assert "0 web addresses" not in edge["text"]


def test_findings_first_visit_and_stale_search():
    d = {"comparison": {"rows": [{"artifact": "history"}], "extensions": {}},
         "aichat": {"profiles": {"edge/Default": {
             "summary": {"services": ["ChatGPT"], "visits": 2, "conversations": 1},
             "history": [{"utc": "2026-12-10T02:04:20.000Z"}],
             "conversations": [{"first_utc": "2026-12-10T02:04:37.540Z"}], "typed_text": []}}}}
    cards = {c["title"]: c for c in build_findings(d, [])["cards"]}
    assert "first visit on 10 Dec 2026, 02:04 UTC" in cards["AI chatbot use"]["items"][0]["text"]
    assert "Not checked" in cards["What was searched for"]["items"][0]["text"]
