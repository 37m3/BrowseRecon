import io
import json
from types import SimpleNamespace

from browserecon.integrations import hindsight, sleuthkit, volatility
from browserecon.integrations.deps import Dep
from browserecon.integrations.urlscan import scan_stream, top_domains


def test_urlscan_ascii_utf16_and_sqlite():
    data = (b"junk https://www.example.com/a?b=1 more " + "http://edge.example.org/x".encode("utf-16-le")
            + b"\x00SQLite format 3\x00" + b"http://nodot/ignored ")
    urls, hits = scan_stream(io.BytesIO(data))
    assert "https://www.example.com/a?b=1" in urls
    assert "http://edge.example.org/x" in urls
    assert not any("nodot" in u for u in urls)
    assert hits == 1
    assert top_domains(urls)[0][1] >= 1


def test_urlscan_does_not_glue_neighbouring_strings():
    # Seen on a real Windows memory image: two strings separated by an apostrophe.
    data = b"\x00https://en.wikipedia.org/wiki/Volatility_(software)'all/googlechromestan?q=x\x00"
    urls, _ = scan_stream(io.BytesIO(data))
    assert "https://en.wikipedia.org/wiki/Volatility_(software)" in urls
    assert not any("'" in u for u in urls)


def test_urlscan_parentheses():
    data = b" https://en.wikipedia.org/wiki/Volatility_(software) (see http://example.com/page) "
    urls, _ = scan_stream(io.BytesIO(data))
    assert "https://en.wikipedia.org/wiki/Volatility_(software)" in urls   # balanced: kept
    assert "http://example.com/page" in urls                               # unbalanced: stripped


def test_urlscan_chunk_boundary_no_double_count():
    url = b"https://boundary.example.com/path"
    data = b"A" * 10_000 + url + b" " + b"B" * 20_000   # URL straddles the first chunk edge
    urls, _ = scan_stream(io.BytesIO(data), chunk=10_010)
    assert urls == {"https://boundary.example.com/path": 1}


def test_hindsight_not_installed_degrades(case, monkeypatch):
    monkeypatch.setattr(hindsight, "detect_hindsight", lambda: Dep("hindsight", False, hint="pip"))
    assert hindsight.run(case)["status"] == "not_run"
    assert any(e["action"] == "hindsight.skipped" for e in map(json.loads, case.custody_path.open()))


def test_hindsight_command():
    cmd = hindsight.build_command("C:/py/Scripts/hindsight.py", __import__("pathlib").Path("p"),
                                  __import__("pathlib").Path("o/hindsight"), "edge")
    assert cmd[1].endswith("hindsight.py") and "-b" in cmd and cmd[cmd.index("-b") + 1] == "Edge"
    assert cmd[cmd.index("-f") + 1] == "sqlite"


def test_volatility_pslist_parse():
    text = json.dumps([{"PID": 4, "PPID": 0, "ImageFileName": "System", "__children": [
        {"PID": 100, "PPID": 4, "ImageFileName": "chrome.exe", "CreateTime": "t", "__children": []},
        {"PID": 200, "PPID": 4, "ImageFileName": "msedge.exe", "CreateTime": "t", "__children": []}]}])
    procs = volatility.parse_pslist_json(text)
    assert [(p["pid"], p["browser"]) for p in procs] == [(100, "chrome"), (200, "edge")]


def test_volatility_end_to_end_mocked(case, tmp_path, monkeypatch):
    img = tmp_path / "mem.raw"; img.write_bytes(b"\x00" * 1024)
    monkeypatch.setattr(volatility, "detect_volatility", lambda: Dep("volatility3", True, "2.x", "vol"))
    # pslist is cut short (as seen on a live capture): it misses Edge PID 200 and lists an exited Chrome
    pslist = json.dumps([{"PID": 100, "ImageFileName": "chrome.exe", "CreateTime": "a", "__children": []},
                         {"PID": 90, "ImageFileName": "chrome.exe", "CreateTime": "b", "ExitTime": "c",
                          "__children": []}])
    psscan = json.dumps([{"PID": 100, "ImageFileName": "chrome.exe", "CreateTime": "a", "__children": []},
                         {"PID": 200, "ImageFileName": "msedge.exe", "CreateTime": "d", "__children": []},
                         {"PID": 90, "ImageFileName": "chrome.exe", "CreateTime": "b", "ExitTime": "c",
                          "__children": []}])
    dumped = []

    def fake_run(cmd, timeout):
        if "windows.pslist.PsList" in cmd:
            return SimpleNamespace(returncode=0, stdout=pslist, stderr="")
        if "windows.psscan.PsScan" in cmd:
            return SimpleNamespace(returncode=0, stdout=psscan, stderr="")
        pid = cmd[cmd.index("--pid") + 1]
        if pid == "200":      # found only by psscan -> BrowseRecon's own plugin
            assert "browserecon_vads.ScanVadDump" in cmd and cmd[cmd.index("-p") + 1].endswith("volplugins")
        else:
            assert "windows.vadinfo.VadInfo" in cmd and "--dump" in cmd
        dumped.append(pid)
        out = __import__("pathlib").Path(cmd[cmd.index("-o") + 1])
        url = b"https://private.example.com/incognito" if pid == "200" else b"https://bank.example.net/"
        prompt = "Write a poem about chain of custody".encode("utf-16-le") if pid == "200" else b""
        (out / f"pid.{pid}.vad.0x10000-0x1ffff.dmp").write_bytes(b"\x00" + url + b"\x00")
        (out / f"pid.{pid}.vad.0x20000-0x2ffff.dmp").write_bytes(b"\x00" + prompt + b"\x00" + url)
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(volatility, "_run", fake_run)
    res = volatility.run(case, img, keywords=["chain of custody"])
    assert dumped == ["100", "200"]                                   # exited PID 90 not dumped
    procs = {p["pid"]: p for p in res["processes"]}
    assert procs[90]["status"] == "exited" and procs[200]["found_by"] == ["psscan"]
    assert procs[100]["found_by"] == ["pslist", "psscan"] and procs[100]["dump_files"] == 2
    assert procs[100]["urls"] == 1                                    # same URL in two regions counted once
    assert procs[200]["dump_plugin"] == "browserecon_vads.ScanVadDump"
    assert (volatility.PLUGIN_DIR / "browserecon_vads.py").exists()
    assert res["keywords"]["matches"] == {"chrome": {"chain of custody": 0}, "edge": {"chain of custody": 1}}
    assert "Write a poem about chain of custody" in res["keywords"]["hits"][0]["context"]
    assert res["keywords"]["hits"][0]["region"] == "pid.200.vad.0x20000-0x2ffff.dmp"
    assert (case.root / "output/memory/memory_keyword_hits.csv").exists()
    assert res["browsers"]["edge"]["unique_urls"] == 1
    assert res["browsers"]["chrome"]["unique_urls"] == 1
    assert not list((case.root / "output/memory/dumps").glob("*.dmp"))   # dumps removed by default
    actions = [json.loads(l)["action"] for l in case.custody_path.open()]
    assert "memory.pslist.missed" in actions and "memory.psscan.done" in actions


def test_volatility_memmap_option(case, tmp_path, monkeypatch):
    img = tmp_path / "mem.raw"; img.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(volatility, "detect_volatility", lambda: Dep("volatility3", True, "2.x", "vol"))
    seen = []

    def fake_run(cmd, timeout):
        seen.append(cmd)
        if "windows.pslist.PsList" in cmd:
            return SimpleNamespace(returncode=0, stdout=json.dumps([{"PID": 5, "ImageFileName": "msedge.exe"}]), stderr="")
        if "--pid" in cmd:
            (__import__("pathlib").Path(cmd[cmd.index("-o") + 1]) / "pid.5.dmp").write_bytes(b"x")
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")
    monkeypatch.setattr(volatility, "_run", fake_run)
    res = volatility.run(case, img, dump_method="memmap", psscan=False)
    assert res["plugin"] == "windows.memmap.Memmap"
    assert not any("windows.psscan.PsScan" in c for c in seen)


FLS = """r/r * 1234-128-1:\tUsers/demo/AppData/Local/Google/Chrome/User Data/Default/History-journal
r/r * 2222-128-1(realloc):\tUsers/demo/AppData/Local/Microsoft/Edge/User Data/Default/Cache/x
r/r * 3333-128-1:\tWindows/Temp/unrelated.tmp
d/d * 4444-144-1:\tUsers/demo/AppData/Local/Microsoft/Edge/User Data/Default/Old
"""

MMLS = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0001026047   0001024000   NTFS / exFAT (0x07)
"""


def test_tsk_parsers():
    entries = sleuthkit.parse_fls(FLS)
    assert [(e.browser, e.inode, e.realloc) for e in entries] == [
        ("chrome", "1234-128-1", False), ("edge", "2222-128-1", True), ("edge", "4444-144-1", False)]
    assert sleuthkit.ntfs_offsets(sleuthkit.parse_mmls(MMLS)) == [2048]


def test_tsk_not_installed(case, tmp_path, monkeypatch):
    monkeypatch.setattr(sleuthkit, "_tool", lambda n: None)
    assert sleuthkit.run(case, tmp_path / "x.dd")["status"] == "not_run"


def test_tsk_end_to_end_mocked(case, tmp_path, monkeypatch):
    img = tmp_path / "disk.dd"; img.write_bytes(b"\x00" * 512)
    monkeypatch.setattr(sleuthkit, "_tool", lambda n: n)

    def fake_run(cmd, **kw):
        if cmd[0] == "mmls":
            return SimpleNamespace(returncode=0, stdout=MMLS, stderr="")
        if cmd[0] == "fls":
            return SimpleNamespace(returncode=0, stdout=FLS, stderr="")
        if cmd[0] == "icat":
            kw["stdout"].write(b"SQLite format 3\x00recovered")
            return SimpleNamespace(returncode=0, stderr=b"")
        raise AssertionError(cmd)

    class FakePopen:
        def __init__(self, cmd, **kw):
            self.stdout = io.BytesIO(b"slack https://slack.example.com/p SQLite format 3\x00")
        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(sleuthkit.subprocess, "run", fake_run)
    monkeypatch.setattr(sleuthkit.subprocess, "Popen", FakePopen)
    res = sleuthkit.run(case, img)
    assert res["offsets"] == [2048]
    assert res["recovered_counts"] == {"chrome": 1, "edge": 0}
    assert res["deleted_counts"] == {"chrome": 1, "edge": 1}       # realloc listed, not recovered
    assert res["slack"]["2048"]["sqlite_headers"] == 1
    assert res["slack"]["2048"]["returncode"] == 0
    assert res["slack"]["2048"]["bytes"] == 50 and res["slack"]["2048"]["nonzero_bytes"] == 49
    assert res["slack"]["2048"]["unique_urls"] == 1
    assert res["unallocated"]["2048"]["unique_urls"] == 1 and res["unallocated"]["2048"]["returncode"] == 0


def test_tools_found_next_to_interpreter(tmp_path, monkeypatch):
    import sys
    from browserecon.integrations import deps
    exe = tmp_path / ("hindsight.exe" if sys.platform == "win32" else "hindsight")
    exe.write_text("")
    exe.chmod(0o755)
    monkeypatch.setattr(deps.sys, "executable", str(tmp_path / "python"))
    monkeypatch.setenv("PATH", "")
    monkeypatch.delenv("BROWSERECON_HINDSIGHT", raising=False)
    found = deps._which("hindsight")
    # Windows adds the PATHEXT spelling (hindsight.EXE): compare case-insensitively there
    assert found and __import__("os").path.normcase(found) == __import__("os").path.normcase(str(exe))


def test_urlscan_stream_length_multiple_of_chunk():
    import io
    from browserecon.integrations.urlscan import scan_stream
    data = b"\x00" * 8100 + b"https://edge.example.org/tail"   # inside the held-back overlap
    data += b"\x00" * (8192 - len(data))
    assert len(data) == 8192
    urls, _ = scan_stream(io.BytesIO(data), chunk=4096)
    assert "https://edge.example.org/tail" in urls


def test_volatility_partial_dump_is_scanned(case, tmp_path, monkeypatch):
    img = tmp_path / "mem.raw"; img.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(volatility, "detect_volatility", lambda: Dep("volatility3", True, "2.x", "vol"))

    def fake_run(cmd, timeout):
        if "windows.pslist.PsList" in cmd:
            return SimpleNamespace(returncode=0, stdout=json.dumps([{"PID": 7, "ImageFileName": "msedge.exe"}]), stderr="")
        if "--pid" in cmd:
            (__import__("pathlib").Path(cmd[cmd.index("-o") + 1]) / "pid.7.vad.0x1-0x2.dmp").write_bytes(
                b"\x00https://partial.example.org/\x00")
            return SimpleNamespace(returncode=1, stdout="", stderr="UnicodeEncodeError")
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")
    monkeypatch.setattr(volatility, "_run", fake_run)
    res = volatility.run(case, img)
    assert res["processes"][0]["status"] == "partial" and res["browsers"]["edge"]["unique_urls"] == 1
    actions = [json.loads(l)["action"] for l in case.custody_path.open()]
    assert "memory.dump.partial" in actions


def test_volatility_browser_selection(case, tmp_path, monkeypatch):
    img = tmp_path / "mem.raw"; img.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(volatility, "detect_volatility", lambda: Dep("volatility3", True, "2.x", "vol"))
    dumped = []

    def fake_run(cmd, timeout):
        if "windows.pslist.PsList" in cmd:
            return SimpleNamespace(returncode=0, stdout=json.dumps([{"PID": 1, "ImageFileName": "msedge.exe"},
                                                                     {"PID": 2, "ImageFileName": "chrome.exe"}]), stderr="")
        if "--pid" in cmd:
            pid = cmd[cmd.index("--pid") + 1]; dumped.append(pid)
            (__import__("pathlib").Path(cmd[cmd.index("-o") + 1]) / f"pid.{pid}.vad.0x1-0x2.dmp").write_bytes(b"x")
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")
    monkeypatch.setattr(volatility, "_run", fake_run)
    res = volatility.run(case, img, browsers=["chrome"])
    assert dumped == ["2"]
    assert {p["pid"]: p["status"] for p in res["processes"]} == {1: "not selected", 2: "ok"}


def test_volatility_browser_runs_merge(case, tmp_path, monkeypatch):
    """A Chrome-only pass then an Edge-only pass of the same image end up in one summary."""
    img = tmp_path / "mem.raw"; img.write_bytes(b"\x00" * 16)
    monkeypatch.setattr(volatility, "detect_volatility", lambda: Dep("volatility3", True, "2.x", "vol"))
    content = {"1": b"https://edge.example.org/page bravo prompt", "2": b"https://chrome.example.org/x alpha prompt"}
    dumped = []

    def fake_run(cmd, timeout):
        if "windows.pslist.PsList" in cmd:
            return SimpleNamespace(returncode=0, stdout=json.dumps([{"PID": 1, "ImageFileName": "msedge.exe"},
                                                                     {"PID": 2, "ImageFileName": "chrome.exe"}]), stderr="")
        if "--pid" in cmd:
            pid = cmd[cmd.index("--pid") + 1]; dumped.append(pid)
            (__import__("pathlib").Path(cmd[cmd.index("-o") + 1]) / f"pid.{pid}.vad.0x1-0x2.dmp").write_bytes(content[pid])
        return SimpleNamespace(returncode=0, stdout="[]", stderr="")
    monkeypatch.setattr(volatility, "_run", fake_run)
    kws = ["alpha prompt", "bravo prompt"]
    first = volatility.run(case, img, browsers=["chrome"], keywords=kws)
    assert first["browsers"]["edge"]["unique_urls"] == 0
    res = volatility.run(case, img, browsers=["edge"], keywords=kws)
    assert dumped == ["2", "1"]
    st = {p["pid"]: (p["status"], p.get("from_previous_run", False)) for p in res["processes"]}
    assert st == {1: ("ok", False), 2: ("ok", True)}
    assert res["browsers"]["chrome"]["unique_urls"] == 1 and res["browsers"]["edge"]["unique_urls"] == 1
    assert res["keywords"]["matches"] == {"chrome": {"alpha prompt": 1, "bravo prompt": 0},
                                          "edge": {"alpha prompt": 0, "bravo prompt": 1}}
    urls = (case.out("memory") / "memory_urls.csv").read_text(encoding="utf-8")
    assert "chrome.example.org" in urls and "edge.example.org" in urls
    # --no-merge: only this run's processes
    res = volatility.run(case, img, browsers=["edge"], keywords=kws, merge=False)
    assert res["browsers"]["chrome"]["unique_urls"] == 0
