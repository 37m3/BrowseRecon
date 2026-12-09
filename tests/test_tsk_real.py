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
