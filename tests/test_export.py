"""browserecon export: Excel workbook + ZIP of CSV folders."""
import csv
import io
import json
import zipfile

from openpyxl import load_workbook

from browserecon.acquisition import acquire, verify_evidence
from browserecon.compare import build_comparison
from browserecon.custody import read_entries
from browserecon.discovery import discover
from browserecon.export import export_case
from browserecon.hashing import sha256_file
from browserecon.timeline import build_timeline


def _case(case, source_tree):
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    build_comparison(case); build_timeline(case)
    (case.out("analysis") / "verify.json").write_text(json.dumps(verify_evidence(case)), encoding="utf-8")
    return case


def test_export_xlsx_and_zip(case, source_tree):
    res = export_case(_case(case, source_tree))
    x, z = res["files"]["xlsx"], res["files"]["zip"]
    assert x["path"].endswith("TEST-001_export.xlsx") and z["path"].endswith("TEST-001_export.zip")

    wb = load_workbook(x["path"])
    assert wb.sheetnames[:3] == ["Contents", "Summary", "Comparison"]
    for name in ("Timeline", "Searches", "Visits", "Downloads", "Extensions", "Evidence files", "Chain of custody"):
        assert name in wb.sheetnames
    assert "Memory URLs" not in wb.sheetnames                      # no data -> no tab
    s = wb["Searches"]
    assert s.freeze_panes == "A2" and s.auto_filter.ref
    assert {r[5] for r in s.iter_rows(min_row=2, values_only=True)} == {"chrome search term", "edge search term"}
    summary = [r[2] for r in wb["Summary"].iter_rows(min_row=2, values_only=True)]
    assert "Can be trusted" in summary
    assert wb["Contents"]["A5"].hyperlink.location or wb["Contents"]["A5"].hyperlink.target

    with zipfile.ZipFile(z["path"]) as zf:
        names = set(zf.namelist())
        assert {"README.txt", "SHA256SUMS.txt", "01_summary/summary.csv", "02_browsing/comparison.csv",
                "02_browsing/searches.csv", "07_integrity/evidence_manifest.csv",
                "07_integrity/chain_of_custody.jsonl"} <= names
        import hashlib
        for line in zf.read("SHA256SUMS.txt").decode().splitlines():
            h, path = line.split("  ", 1)
            assert hashlib.sha256(zf.read(path)).hexdigest() == h
        rows = list(csv.DictReader(io.StringIO(zf.read("02_browsing/comparison.csv").decode("utf-8-sig"))))
        hist = next(r for r in rows if r["artifact"] == "History (URLs)")
        assert (hist["chrome"], hist["edge"]) == ("8", "5")

    last = read_entries(case.custody_path)[-1]
    assert last["action"] == "export"
    assert last["details"]["files"]["zip"]["sha256"] == sha256_file(z["path"])


def test_export_zip_only(case, source_tree):
    res = export_case(_case(case, source_tree), ("zip",))
    assert list(res["files"]) == ["zip"]
