import json
import os
import stat

from browserecon.acquisition import acquire, verify_evidence
from browserecon.compare import build_comparison
from browserecon.discovery import discover
from browserecon.soundness import assess


def _prepare(case, source_tree, verify=True):
    acquire(case, discover(["chrome", "edge"], source_root=str(source_tree)), check_running=False)
    build_comparison(case)
    if verify:
        (case.out("analysis") / "verify.json").write_text(json.dumps(verify_evidence(case)), encoding="utf-8")
    return case


def test_clean_case_passes(case, source_tree):
    res = assess(_prepare(case, source_tree))
    st = {i["id"]: i["status"] for i in res["items"]}
    assert st["S1"] == st["S2"] == st["S3"] == st["S4"] == st["S5"] == st["S6"] == "pass"
    assert st["S8"] == "warn"                       # Hindsight not run in this test
    assert res["summary"]["fail"] == 0
    assert (case.root / "output" / "analysis" / "soundness.json").exists()


def test_tampered_evidence_fails(case, source_tree):
    _prepare(case, source_tree, verify=False)
    victim = next(p for p in case.evidence_dir.rglob("History") if p.is_file())
    os.chmod(victim, stat.S_IWRITE | stat.S_IREAD)
    victim.write_bytes(victim.read_bytes() + b"x")
    (case.out("analysis") / "verify.json").write_text(json.dumps(verify_evidence(case)), encoding="utf-8")
    st = {i["id"]: i["status"] for i in assess(case)["items"]}
    assert st["S3"] == "fail"
    assert st["S4"] == "warn"                       # one evidence file no longer read-only


def test_hindsight_cross_check(case, source_tree):
    _prepare(case, source_tree)
    comp = json.loads((case.root / "output" / "analysis" / "comparison.json").read_text())
    rows = {r["artifact"]: r for r in comp["rows"]}
    profiles = {}
    for b in ("chrome", "edge"):
        for prof, d in rows["bookmarks"][f"{b}_profiles"].items():
            profiles[f"{b}/{prof}"] = {"status": "ok", "summary": {
                "bookmark": d["count"],
                "url": rows["visits"][f"{b}_profiles"][prof]["count"] + (1 if b == "edge" else 0)}}
    (case.out("hindsight") / "hindsight_results.json").write_text(
        json.dumps({"status": "ran", "profiles": profiles}), encoding="utf-8")
    res = assess(case)
    s8 = next(i for i in res["items"] if i["id"] == "S8")
    assert s8["status"] == "warn" and "edge Visits / visit counts" in s8["evidence"]
    assert any(c["artifact"] == "Bookmarks" and c["match"] for c in res["cross_check"])


def test_all_skipped_acquisition_does_not_pass(case):
    """Regression: a manifest whose only file was LOCKED_SKIPPED must not pass S1-S3 ('All 0 files')."""
    import csv
    from browserecon.acquisition import MANIFEST_FIELDS
    case.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with open(case.manifest_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=MANIFEST_FIELDS)
        w.writeheader()
        w.writerow({"browser": "chrome", "profile": "Default", "relative_path": "History",
                    "source_path": "C:/x/History", "status": "LOCKED_SKIPPED", "error": "locked"})
    (case.out("analysis") / "verify.json").write_text(json.dumps(
        {"verified": 0, "mismatched": [], "missing": [], "chain_ok": True}), encoding="utf-8")
    items = {i["id"]: i for i in assess(case)["items"]}
    for cid in ("S1", "S2", "S3"):
        assert items[cid]["status"] != "pass", cid
        assert "Insufficient evidence: 0 files checked" in items[cid]["evidence"], cid
    assert "All 0" not in items["S1"]["evidence"]
