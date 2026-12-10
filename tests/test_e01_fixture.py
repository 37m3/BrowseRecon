"""The Sleuth Kit reads an E01 image (fixture made with ewfacquire). Skipped if TSK lacks libewf."""
import shutil
import subprocess
from pathlib import Path

import pytest

from browserecon.hashing import sha256_file
from browserecon.integrations import sleuthkit


def _tsk_reads_ewf() -> bool:
    if not shutil.which("mmls"):
        return False
    r = subprocess.run(["mmls", "-i", "list"], capture_output=True, text=True)
    return "ewf" in (r.stdout + r.stderr)


@pytest.mark.skipif(not _tsk_reads_ewf(), reason="Sleuth Kit built without libewf (no E01 support)")
def test_e01_fixture_recovers_deleted_history(case):
    e01 = Path(__file__).parent / "fixtures" / "e01" / "fat_deleted_history.E01"
    res = sleuthkit.run(case, e01, offset=0, slack=False)
    assert res["deleted_counts"]["chrome"] == 1
    rec = res["deleted"][0]
    assert sha256_file(rec["recovered_path"]) == "b96fd8c4ef50831d0331c17a8d76d0d67d4ab79dc150564863ebf9178d58e2d2"
