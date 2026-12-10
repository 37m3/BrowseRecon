"""Forensic soundness: the criteria BrowseRecon is built to meet, checked against this case's records.

Each criterion names the principle it comes from:
  ACPO   ACPO Good Practice Guide for Digital Evidence (2012), Principles 1-4.
  27037  ISO/IEC 27037:2012, identification, collection, acquisition and preservation of digital
         evidence (principles: auditability, repeatability, reproducibility, justifiability).
  27041  ISO/IEC 27041:2015, assuring the suitability and adequacy of investigative methods (validation).
  800-86 NIST SP 800-86 (2006), Guide to Integrating Forensic Techniques into Incident Response
         (collection, examination, analysis, reporting; preserve integrity with hashes).

Status per criterion: pass, warn (met with a caveat the examiner must explain), fail, or
design (met by how the tool is built; nothing case-specific to measure).
"""
from __future__ import annotations

import csv
import json
import os
import stat
from pathlib import Path

from .case import Case
from .custody import read_entries, verify_chain

# BrowseRecon comparison row -> Hindsight timeline type, for the cross-tool check.
HINDSIGHT_MAP = {
    "visits": "url",
    "downloads": "download",
    "cookies": "cookie (created)",
    "cache": "cache",
    "autofill": "autofill",
    "bookmarks": "bookmark",
    "extensions": "extension (installed)",
}


def _json(p: Path):
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def _manifest(case: Case) -> list[dict]:
    if not case.manifest_path.exists():
        return []
    with open(case.manifest_path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _item(cid, criterion, standards, how, status, evidence):
    return {"id": cid, "criterion": criterion, "standards": standards, "how": how,
            "status": status, "evidence": evidence}


def cross_check(case: Case) -> list[dict]:
    """Compare BrowseRecon's counts with Hindsight's, per profile and artifact."""
    comp = _json(case.root / "output" / "analysis" / "comparison.json")
    hs = _json(case.root / "output" / "hindsight" / "hindsight_results.json")
    if not comp or not hs or hs.get("status") != "ran":
        return []
    rows = {r["artifact"]: r for r in comp["rows"]}
    out = []
    for key, hs_type in HINDSIGHT_MAP.items():
        row = rows.get(key)
        if not row:
            continue
        for b in ("chrome", "edge"):
            for prof, d in (row.get(f"{b}_profiles") or {}).items():
                hp = (hs.get("profiles") or {}).get(f"{b}/{prof}") or {}
                summary = hp.get("summary") or {}
                if hp.get("status") != "ok" or "error" in summary:
                    continue
                ours, theirs = d.get("count"), summary.get(hs_type, 0)
                out.append({"browser": b, "profile": prof, "artifact": row["label"],
                            "browserecon": ours, "hindsight_type": hs_type, "hindsight": theirs,
                            "match": ours == theirs})
    return out


def assess(case: Case) -> dict:
    manifest = _manifest(case)
    copied = [r for r in manifest if r["status"] in ("OK", "VIA_VSS", "SOURCE_CHANGED", "COPY_MISMATCH")]
    n = len(manifest)
    status = {s: sum(1 for r in manifest if r["status"] == s) for s in
              ("OK", "VIA_VSS", "SOURCE_CHANGED", "COPY_MISMATCH", "LOCKED_SKIPPED")}
    items = []

    # 1. Original evidence left unchanged.
    same = sum(1 for r in copied if r["sha256_pre"] and r["sha256_pre"] == r["sha256_post"])
    if not manifest:
        st, ev = "fail", "No acquisition manifest: acquisition not run."
    elif not copied:
        st, ev = "warn", (f"Insufficient evidence: 0 files checked. None of the {n:,} files in the manifest "
                          f"was copied (LOCKED_SKIPPED: {status['LOCKED_SKIPPED']:,}), so no before/after "
                          "hash comparison was possible.")
    elif status["SOURCE_CHANGED"]:
        st = "warn"
        ev = (f"{same:,} of {len(copied):,} source files had the same SHA-256 before and after copying. "
              f"{status['SOURCE_CHANGED']:,} changed during copying because the browser was running; "
              "each is flagged SOURCE_CHANGED in the manifest and must be explained.")
    elif same < len(copied):
        st = "warn"
        ev = (f"{same:,} of {len(copied):,} copied source files had the same SHA-256 before and after copying; "
              f"{len(copied) - same:,} could not be confirmed (see the manifest).")
    else:
        st = "pass"
        ev = (f"All {same:,} source files had the same SHA-256 before and after copying"
              + (f" ({status['VIA_VSS']:,} read from a Volume Shadow Copy)." if status["VIA_VSS"] else "."))
    items.append(_item("S1", "Original evidence is not changed by acquisition",
                       "ACPO Principle 1; ISO/IEC 27037 (preservation); NIST SP 800-86 (collection)",
                       "Source opened read-only; refuses to copy a running browser unless the examiner "
                       "chooses --live-mode shadow (VSS copy) or best-effort (files changed during the "
                       "copy are flagged SOURCE_CHANGED); source re-hashed after copying.", st, ev))

    # 2. Copy is exact.
    exact = sum(1 for r in copied if r["sha256_copy"] and r["sha256_copy"] == r["sha256_pre"])
    st = "fail" if status["COPY_MISMATCH"] or not manifest else (
        "warn" if status["LOCKED_SKIPPED"] or exact == 0 or exact < len(copied) else "pass")
    ev = (f"{exact:,} of {len(copied):,} copies match the source SHA-256; "
          f"COPY_MISMATCH: {status['COPY_MISMATCH']}; LOCKED_SKIPPED: {status['LOCKED_SKIPPED']}.")
    if manifest and exact == 0:
        ev = "Insufficient evidence: 0 files checked. " + ev
    items.append(_item("S2", "Each acquired copy is a verified exact copy",
                       "ISO/IEC 27037 (acquisition, verification by hash); NIST SP 800-86",
                       "SHA-256 of every file before copying, of the copy, and of the source again.",
                       st, ev))

    # 3. Evidence unchanged since acquisition.
    v = _json(case.root / "output" / "analysis" / "verify.json")
    if not v:
        st, ev = "warn", "browserecon verify has not been run on this case."
    else:
        bad = len(v.get("mismatched", [])) + len(v.get("missing", []))
        checked = v.get("verified", 0) or 0
        st = "fail" if bad else ("pass" if checked > 0 else "warn")
        ev = (f"Re-hashed {checked:,} evidence files: {len(v.get('mismatched', []))} "
              f"mismatched, {len(v.get('missing', []))} missing.")
        if not bad and checked == 0:
            ev = "Insufficient evidence: 0 files checked. " + ev
    items.append(_item("S3", "Preserved evidence still matches its acquisition hashes",
                       "ISO/IEC 27037 (preservation); NIST SP 800-86 (examination)",
                       "browserecon verify re-hashes evidence/ against the manifest.", st, ev))

    # 4. Evidence write-protected; tools only open working copies.
    ev_files = [p for p in case.evidence_dir.rglob("*") if p.is_file()] if case.evidence_dir.exists() else []
    ro = sum(1 for p in ev_files if not (os.stat(p).st_mode & stat.S_IWRITE))
    st = "pass" if ev_files and ro == len(ev_files) else ("warn" if ev_files else "fail")
    items.append(_item("S4", "Evidence is write-protected; analysis runs on a working copy",
                       "ACPO Principle 1; ISO/IEC 27037 (preservation)",
                       "evidence/ files are set read-only; Hindsight, counters and the timeline open "
                       "working/ copies, SQLite with query_only.",
                       st, f"{ro:,} of {len(ev_files):,} evidence files are read-only."))

    # 5. Audit trail.
    entries = read_entries(case.custody_path)
    ok, problems = verify_chain(case.custody_path)
    st = "pass" if ok and entries else "fail"
    ev = (f"{len(entries)} custody entries; hash chain {'intact' if ok else 'BROKEN: ' + '; '.join(problems[:3])}. "
          f"Actions logged: {', '.join(sorted({e['action'].split('.')[0] for e in entries}))}.")
    items.append(_item("S5", "Every action is recorded in a tamper-evident audit trail",
                       "ACPO Principle 3; ISO/IEC 27037 (auditability)",
                       "Append-only JSONL log; each entry holds the SHA-256 of the previous one, the "
                       "UTC time, the examiner, the command and its output hashes.", st, ev))

    # 6. Responsibility.
    examiners = sorted({e.get("examiner") for e in entries if e.get("examiner")})
    items.append(_item("S6", "The responsible examiner is identified for every step",
                       "ACPO Principles 2 and 4",
                       "Examiner set at case creation, can be overridden per step, stored in every "
                       "custody entry.", "pass" if examiners else "fail",
                       f"Examiner(s): {', '.join(examiners) or 'none recorded'}."))

    # 7. Repeatability / reproducibility.
    env = next((e.get("env") for e in entries if e.get("env")), {})
    cmds = sum(1 for e in entries if "cmd" in (e.get("details") or {}) or e["action"] == "cli.invoke")
    st = "pass" if env and cmds else "warn"
    items.append(_item("S7", "The process can be repeated and reproduced",
                       "ISO/IEC 27037 (repeatability, reproducibility); NIST SP 800-86 (reporting)",
                       "Host, OS, Python and tool versions recorded; every command line logged; "
                       "counts are deterministic SQL/JSON reads of the working copy.", st,
                       f"Environment recorded: {'yes' if env else 'no'}; command lines logged: {cmds}."))

    # 8. Validation by an independent tool.
    xc = cross_check(case)
    if not xc:
        st, ev = "warn", "Hindsight not run on this case, so no independent cross-check."
    else:
        bad = [c for c in xc if not c["match"]]
        st = "pass" if not bad else "warn"
        ev = (f"{len(xc) - len(bad)} of {len(xc)} artifact counts match Hindsight exactly"
              + ("." if not bad else "; differ: " + "; ".join(
                  f"{c['browser']} {c['artifact']} {c['browserecon']} vs {c['hindsight']}" for c in bad) + "."))
    items.append(_item("S8", "Results are validated against an independent tool",
                       "ISO/IEC 27041 (method validation); ISO/IEC 27037 (justifiability)",
                       "Record counts compared with Hindsight run on the same working copies.", st, ev))

    # 9-10. By design.
    items.append(_item("S9", "Timestamps are normalised and unambiguous",
                       "NIST SP 800-86 (analysis); ISO/IEC 27037 (justifiability)",
                       "WebKit, Unix and file times converted to UTC ISO-8601 with 'Z'; the raw value "
                       "stays in the working copy.", "design", "All report and CSV times are UTC."))
    items.append(_item("S10", "Collection is proportionate; secrets are not exposed",
                       "ISO/IEC 27037 (justifiability)",
                       "Only browser profile folders are copied; passwords, cookie values and cards "
                       "are counted, never decrypted.", "design", "No decryption is performed."))

    result = {"items": items, "cross_check": xc,
              "summary": {s: sum(1 for i in items if i["status"] == s)
                          for s in ("pass", "warn", "fail", "design")}}
    (case.out("analysis") / "soundness.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result
