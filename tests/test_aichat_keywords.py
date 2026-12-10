import io
import sqlite3

import pytest

from browserecon.aichat import analyze, site_of
from browserecon.keywords import KeywordScanner, load_keywords
from browserecon.leveldb import read_dir, snappy_decompress
from browserecon.search import search_profiles
from tests.fixtures.leveldb_writer import snappy_literal, write_ldb, write_log

PROMPT = "Explain how NTFS stores deleted files"


def test_snappy_literal_and_copies():
    assert snappy_decompress(snappy_literal(b"hello world" * 50)) == b"hello world" * 50
    # hand-made: literal "abcd" then copy (1-byte offset form) of 8 bytes from offset 4 -> "abcdabcdabcd"
    stream = bytes([12]) + bytes([3 << 2]) + b"abcd" + bytes([((8 - 4) << 2) | 1, 4])
    assert snappy_decompress(stream) == b"abcdabcdabcd"


def test_snappy_against_reference():
    snappy = pytest.importorskip("snappy")
    data = (b"https://chatgpt.com/c/123 " * 200) + bytes(range(256)) * 4
    assert snappy_decompress(snappy.compress(data)) == data


def test_leveldb_log_and_table(tmp_path):
    d = tmp_path / "db"
    write_log(d / "000003.log", [(b"k1", b"v1"), (b"gone", None)], seq=5, split=True)
    write_ldb(d / "000005.ldb", [(b"a", b"old value"), (b"b", None)])
    recs = list(read_dir(d))
    assert [(r.key, r.value, r.live, r.origin) for r in recs] == [
        (b"k1", b"v1", True, "log"), (b"gone", b"", False, "log"),
        (b"a", b"old value", True, "ldb"), (b"b", b"", False, "ldb")]
    assert recs[0].seq == 5 and recs[2].compressed


def test_keyword_scanner_utf16_case_and_chunks():
    data = b"\x00" * 5000 + PROMPT.upper().encode("utf-16-le") + b"\x00" * 3000 + b"ntfs stores deleted"
    sc = KeywordScanner(["ntfs stores deleted"])
    sc.scan_stream(io.BytesIO(data), chunk=4096)
    assert sc.counts["ntfs stores deleted"] == 2
    assert {h.encoding for h in sc.hits} == {"utf-16le", "utf-8"}
    assert any("EXPLAIN HOW NTFS" in h.context for h in sc.hits)


def test_load_keywords(tmp_path):
    f = tmp_path / "k.txt"
    f.write_text("# comment\nalpha\n\nbeta\nalpha\n", encoding="utf-8")
    assert load_keywords(["gamma", "alpha"], str(f)) == ["gamma", "alpha", "beta"]


def _chat_profile(prof):
    prof.mkdir(parents=True)
    con = sqlite3.connect(prof / "History")
    con.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)")
    con.execute("CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)")
    con.execute("INSERT INTO urls VALUES (1, 'https://chatgpt.com/', 'ChatGPT', 1)")
    con.execute("INSERT INTO urls VALUES (2, 'https://chatgpt.com/c/6757a1b2-0000-8000-9000-0123456789ab', "
                "'NTFS deleted files explained', 2)")
    con.execute("INSERT INTO urls VALUES (3, 'https://example.com/', 'Example', 1)")
    for i, (u, t) in enumerate([(1, 13410000000000000), (2, 13410000060000000), (2, 13410000120000000),
                                (3, 13410000180000000)], start=1):
        con.execute("INSERT INTO visits VALUES (?, ?, ?, 0)", (i, u, t))
    con.commit(); con.close()
    (prof / "Network").mkdir()
    con = sqlite3.connect(prof / "Network" / "Cookies")
    con.execute("CREATE TABLE cookies(host_key TEXT, name TEXT, creation_utc INTEGER, expires_utc INTEGER)")
    con.execute("INSERT INTO cookies VALUES ('.chatgpt.com', '__Secure-next-auth.session-token', 13410000000000000, 0)")
    con.execute("INSERT INTO cookies VALUES ('example.com', 'x', 13410000000000000, 0)")
    con.commit(); con.close()
    write_ldb(prof / "Local Storage" / "leveldb" / "000005.ldb", [
        (b"_https://chatgpt.com\x00\x01oai-did", b"\x01device-1234"),
        (b"_https://example.com\x00\x01other", b"\x01nope"),
        (b"META:https://chatgpt.com", b"\x08\x01")])
    write_log(prof / "Session Storage" / "000003.log", [
        (b"namespace-0f8b6d64_1a2b_4c3d_9e8f_00112233aabb-https://chatgpt.com/", b"7"),
        (b"map-7-draft", PROMPT.encode("utf-16-le"))])
    (prof / "Session Storage" / "CURRENT").write_text("MANIFEST-000001\n")
    value = b"\xff\x0f\x6f\x22\x04text" + b"c" + bytes([len(PROMPT) * 2]) + PROMPT.encode("utf-16-le")
    write_ldb(prof / "IndexedDB" / "https_chatgpt.com_0.indexeddb.leveldb" / "000005.ldb",
              [(b"\x00\x01\x01\x01conv", value)])


def test_aichat_analyze(case):
    _chat_profile(case.working_dir / "chrome" / "Default")
    res = analyze(case)
    e = res["profiles"]["chrome/Default"]
    assert e["summary"]["services"] == ["ChatGPT"]
    assert e["summary"]["visits"] == 3 and e["summary"]["conversations"] == 1
    conv = e["conversations"][0]
    assert conv["conversation_id"] == "6757a1b2-0000-8000-9000-0123456789ab"
    assert conv["title"] == "NTFS deleted files explained" and conv["visits"] == 2
    assert [c["name"] for c in e["cookies"]] == ["__Secure-next-auth.session-token"]
    assert [(x["key"], x["value_preview"]) for x in e["local_storage"]] == [("oai-did", "device-1234")]
    assert e["session_storage"][0]["value_preview"] == PROMPT
    assert any(PROMPT in t for t in e["indexeddb"][0]["text_fragments"])
    assert (case.root / "output" / "analysis" / "ai_conversations.csv").exists()


def test_search_profiles_finds_prompt_in_compressed_leveldb(case):
    _chat_profile(case.working_dir / "edge" / "Default")
    res = search_profiles(case, ["NTFS stores deleted"])
    files = {(h["file"], h["method"]) for h in res["hits"]}
    assert ("IndexedDB/https_chatgpt.com_0.indexeddb.leveldb", "leveldb (decompressed)") in \
        {(f.replace("\\", "/"), m) for f, m in files}
    assert any(f.replace("\\", "/").startswith("Session Storage/") for f, _ in files)
    assert res["total_matches"]["NTFS stores deleted"] >= 2


def test_site_of():
    assert site_of(".chatgpt.com") == "chatgpt.com" and site_of("evilchatgpt.com") is None


def test_report_shows_ai_chat_and_keywords(case):
    from browserecon.report.render import render
    _chat_profile(case.working_dir / "chrome" / "Default")
    analyze(case)
    search_profiles(case, ["NTFS stores deleted"])
    html = render(case).read_text(encoding="utf-8")
    assert "8. AI chatbot activity" in html and "NTFS deleted files explained" in html
    assert "9. Keyword search" in html and "leveldb (decompressed)" in html


@pytest.mark.parametrize("path,cid", [
    ("/c/6757a1b2-0000-8000-9000-0123456789ab", "6757a1b2-0000-8000-9000-0123456789ab"),
    ("/uc/6b1a0874-8a90-83ea-bbe0-b106768a331e", "6b1a0874-8a90-83ea-bbe0-b106768a331e"),
    ("/g/g-abc123-helper/c/6b1a08ac-30f8-83ea-ba8a-4b344bdec7c0", "6b1a08ac-30f8-83ea-ba8a-4b344bdec7c0"),
])
def test_chatgpt_conversation_paths(path, cid):
    import re
    from browserecon.aichat import AI_SITES
    m = re.search(AI_SITES["chatgpt.com"][1], path)
    assert m and m.group(1) == cid


def test_aichat_edge_typed_prompt(case):
    """Edge keeps text typed into site fields in Web Data (seen in the VM with a real ChatGPT prompt)."""
    prof = case.working_dir / "edge" / "Default"
    prof.mkdir(parents=True)
    con = sqlite3.connect(prof / "Web Data")
    con.execute("CREATE TABLE autofill_edge_field_client_info(field_id TEXT, form_signature_v1 TEXT, "
                "form_signature_v2 TEXT, field_signature_v1 TEXT, field_signature_v2 TEXT, domain_signature TEXT, "
                "domain_value TEXT, label TEXT, date_created INTEGER)")
    con.execute("CREATE TABLE autofill_edge_field_values(field_id TEXT, value TEXT, count INTEGER, "
                "date_created INTEGER, date_last_used INTEGER, submission_source INTEGER, is_masked INTEGER)")
    con.execute("INSERT INTO autofill_edge_field_client_info VALUES ('f1','','','','','','chatgpt.com','Chat with ChatGPT',0)")
    con.execute("INSERT INTO autofill_edge_field_client_info VALUES ('f2','','','','','','httpbin.org','Customer name',0)")
    con.execute("INSERT INTO autofill_edge_field_values VALUES ('f1', ?, 1, 1796868275, 1796868275, 6, 0)", (PROMPT,))
    con.execute("INSERT INTO autofill_edge_field_values VALUES ('f2', 'Edge Witness', 1, 1796862595, 1796862595, 6, 0)")
    con.commit(); con.close()
    e = analyze(case)["profiles"]["edge/Default"]
    assert e["summary"]["typed_prompts"] == 1 and e["summary"]["services"] == ["ChatGPT"]
    t = e["typed_text"][0]
    assert (t["text"], t["field_label"], t["created_utc"]) == (PROMPT, "Chat with ChatGPT", "2026-12-10T02:04:35.000Z")
    csv_text = (case.root / "output" / "analysis" / "ai_typed_text.csv").read_text(encoding="utf-8")
    assert PROMPT in csv_text and "Edge Witness" not in csv_text
    from browserecon.report.render import render
    html = render(case).read_text(encoding="utf-8")
    assert "Typed into the site (Edge form data)" in html and PROMPT in html
