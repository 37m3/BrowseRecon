import os
import stat

import pytest

from browserecon import acquisition
from browserecon.acquisition import acquire, acquire_file, FileRecord, verify_evidence, load_manifest
from browserecon.discovery import discover


def snapshot(root):
    out = {}
    for dp, _, fs in os.walk(root):
        for f in fs:
            p = os.path.join(dp, f)
            st = os.stat(p)
            out[p] = (st.st_size, st.st_mtime_ns, open(p, "rb").read())
    return out


def test_discover_offline_root(source_tree):
    profs = discover(["chrome", "edge"], source_root=str(source_tree))
    assert {(p.browser, p.name) for p in profs} == {("chrome", "Default"), ("edge", "Default")}
    assert all(p.os_user == "demo" for p in profs)
    assert next(p for p in profs if p.browser == "chrome").display_name == "Person 1"


def test_discover_live_localappdata(source_tree):
    la = source_tree / "Users" / "demo" / "AppData" / "Local"
    profs = discover(["edge"], local_appdata=str(la))
    assert [p.browser for p in profs] == ["edge"]


def test_acquire_ok_and_originals_untouched(case, source_tree):
    before = snapshot(source_tree)
    profs = discover(["chrome", "edge"], source_root=str(source_tree))
    res = acquire(case, profs, check_running=False)
    assert res.records and all(r.status == "OK" for r in res.records)
    assert all(r.sha256_pre == r.sha256_copy == r.sha256_post for r in res.records)
    assert snapshot(source_tree) == before                       # originals unchanged
    ev = next(case.evidence_dir.rglob("History"))
    assert not os.stat(ev).st_mode & stat.S_IWUSR                # evidence read-only
    assert next(case.working_dir.rglob("History")).exists()      # working copy made
    assert len(load_manifest(case)) == len(res.records)


def test_local_state_copied(case, source_tree):
    acquire(case, discover(["chrome"], source_root=str(source_tree)), check_running=False)
    assert list(case.evidence_dir.rglob("_UserData/Local State"))


def test_copy_mismatch_flagged(tmp_path, monkeypatch):
    src = tmp_path / "src.bin"; src.write_bytes(b"original")
    dst = tmp_path / "out" / "dst.bin"
    real = acquisition._copy_bytes
    def corrupt(s, d):
        real(s, d); os.chmod(d, 0o600); d.write_bytes(b"corrupted")
    monkeypatch.setattr(acquisition, "_copy_bytes", corrupt)
    rec = acquire_file(src, dst, FileRecord("chrome", "p", "src.bin", str(src), str(dst)))
    assert rec.status == "COPY_MISMATCH"


def test_source_changed_flagged(tmp_path, monkeypatch):
    src = tmp_path / "src.bin"; src.write_bytes(b"v1")
    dst = tmp_path / "out" / "dst.bin"
    real = acquisition._copy_bytes
    def change_after(s, d):
        real(s, d); src.write_bytes(b"v2 written by browser")
    monkeypatch.setattr(acquisition, "_copy_bytes", change_after)
    rec = acquire_file(src, dst, FileRecord("chrome", "p", "src.bin", str(src), str(dst)))
    assert rec.status == "SOURCE_CHANGED"


def test_locked_file_flagged(tmp_path, monkeypatch):
    src = tmp_path / "locked.db"; src.write_bytes(b"x")
    monkeypatch.setattr(acquisition, "try_sha256", lambda p: (None, "PermissionError: locked"))
    rec = acquire_file(src, tmp_path / "o" / "l.db", FileRecord("edge", "p", "l", str(src), "o"))
    assert rec.status == "LOCKED_SKIPPED" and "locked" in rec.error


def test_refuse_when_browser_running(case, source_tree, monkeypatch):
    monkeypatch.setattr(acquisition, "running_browsers", lambda: {"chrome": [1234], "edge": []})
    with pytest.raises(acquisition.AcquisitionRefused):
        acquire(case, discover(["chrome"], source_root=str(source_tree)), live_mode="refuse")


def test_case_inside_user_data_refused(tmp_path, source_tree):
    from browserecon.case import Case
    ud = source_tree / "Users/demo/AppData/Local/Google/Chrome/User Data"
    c = Case.create(ud, "BAD", "E")
    with pytest.raises(acquisition.AcquisitionRefused):
        acquire(c, discover(["chrome"], source_root=str(source_tree)), check_running=False)


def test_verify_detects_tampered_evidence(case, source_tree):
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    assert verify_evidence(case)["mismatched"] == []
    ev = next(case.evidence_dir.rglob("Bookmarks"))
    os.chmod(ev, 0o600); ev.write_text("{}")
    res = verify_evidence(case)
    assert len(res["mismatched"]) == 1 and res["custody_chain_ok"]


def test_reacquire_never_overwrites_evidence(case, source_tree):
    profs = discover(["chrome"], source_root=str(source_tree))
    acquire(case, profs, check_running=False)
    with pytest.raises(acquisition.AcquisitionRefused, match="never overwritten"):
        acquire(case, profs, check_running=False)
