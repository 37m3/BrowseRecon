"""Runs the real Sleuth Kit on a small FAT image built with mtools. Skipped if the tools are absent."""
import os
import shutil
import subprocess

import pytest

from browserecon.hashing import sha256_file
from browserecon.integrations import sleuthkit

NEEDED = ("fls", "icat", "mkfs.fat", "mcopy", "mmd", "mdel")
pytestmark = pytest.mark.skipif(not all(shutil.which(t) for t in NEEDED),
                                reason="Sleuth Kit / mtools / dosfstools not installed")


def test_recover_deleted_history_from_fat_image(case, tmp_path):
    img = tmp_path / "fat.img"
    with open(img, "wb") as fh:
        fh.truncate(16 * 1024 * 1024)
    subprocess.run(["mkfs.fat", "-F", "16", str(img)], check=True, capture_output=True)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    parts = ["Users", "demo", "AppData", "Local", "Microsoft", "Edge", "User Data", "Default"]
    for i in range(1, len(parts) + 1):
        subprocess.run(["mmd", "-i", str(img), "::/" + "/".join(parts[:i])], check=True, env=env)
    src = tmp_path / "History"
    src.write_bytes(b"SQLite format 3\x00" + os.urandom(8000))
    dest = "::/" + "/".join(parts) + "/History"
    subprocess.run(["mcopy", "-i", str(img), str(src), dest], check=True, env=env)
    subprocess.run(["mdel", "-i", str(img), dest], check=True, env=env)

    res = sleuthkit.run(case, img, offset=0, slack=False)
    assert res["deleted_counts"]["edge"] == 1
    rec = res["deleted"][0]
    assert rec["recovered_path"] and sha256_file(rec["recovered_path"]) == sha256_file(src)


@pytest.mark.skipif(not shutil.which("ewfacquire"), reason="ewfacquire (libewf) not installed")
def test_e01_image_readable_by_sleuthkit(case, tmp_path):
    """browserecon image --format e01 (ewfacquire), then the Sleuth Kit reads the E01 directly."""
    from browserecon import imaging
    img = tmp_path / "fat.img"
    with open(img, "wb") as fh:
        fh.truncate(16 * 1024 * 1024)
    subprocess.run(["mkfs.fat", "-F", "16", str(img)], check=True, capture_output=True)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    parts = ["Users", "demo", "AppData", "Local", "Google", "Chrome", "User Data", "Default"]
    for i in range(1, len(parts) + 1):
        subprocess.run(["mmd", "-i", str(img), "::/" + "/".join(parts[:i])], check=True, env=env)
    src = tmp_path / "History"
    src.write_bytes(b"SQLite format 3\x00" + os.urandom(8000))
    dest = "::/" + "/".join(parts) + "/History"
    subprocess.run(["mcopy", "-i", str(img), str(src), dest], check=True, env=env)
    subprocess.run(["mdel", "-i", str(img), dest], check=True, env=env)

    res = imaging.acquire_image(case, str(img), tmp_path / "e01" / "fat", fmt="e01", description="test")
    assert res["format"] == "e01" and res["files"] and res["files"][0].endswith(".E01")
    assert res["sha256"] == sha256_file(img)
    if shutil.which("ewfverify"):
        assert res["verified"] is True and res["verify_sha256"] == res["sha256"]
    tsk = sleuthkit.run(case, res["files"][0], offset=0, slack=False)
    assert tsk["deleted_counts"]["chrome"] == 1
    rec = tsk["deleted"][0]
    assert rec["recovered_path"] and sha256_file(rec["recovered_path"]) == sha256_file(src)



def test_unallocated_history_rows_and_keywords(case, tmp_path):
    """A History database deleted from a FAT image: its rows are rebuilt from unallocated space."""
    import sqlite3
    from datetime import datetime, timezone
    from browserecon.timeutil import datetime_to_webkit
    if not shutil.which("blkls"):
        pytest.skip("blkls not installed")
    img = tmp_path / "fat.img"
    with open(img, "wb") as fh:
        fh.truncate(16 * 1024 * 1024)
    subprocess.run(["mkfs.fat", "-F", "16", str(img)], check=True, capture_output=True)
    db = tmp_path / "History"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, visit_count INTEGER "
                "DEFAULT 0, typed_count INTEGER DEFAULT 0, last_visit_time INTEGER, hidden INTEGER DEFAULT 0)")
    t = datetime_to_webkit(datetime(2026, 12, 10, 9, 0, tzinfo=timezone.utc))
    con.execute("INSERT INTO urls VALUES (NULL, 'https://example.org/brtest-edge-del1', 'Deleted test page', 2, 1, ?, 0)", (t,))
    con.commit(); con.close()
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    subprocess.run(["mcopy", "-i", str(img), str(db), "::/History"], check=True, env=env)
    subprocess.run(["mdel", "-i", str(img), "::/History"], check=True, env=env)
    res = sleuthkit.run(case, img, offset=0, slack=False, keywords=["brtest-edge-del1"])
    u = res["unallocated"]["0"]
    assert u["keywords"]["matches"]["brtest-edge-del1"] >= 1
    row = next(r for r in u["history_rows_list"] if r["url"].endswith("brtest-edge-del1"))
    assert row["title"] == "Deleted test page" and row["last_visit_utc"] == "2026-12-10T09:00:00.000Z"
    assert (case.out("disk") / "unallocated_history_rows_o0.csv").exists()
