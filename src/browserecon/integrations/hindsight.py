"""Run Hindsight (pyhindsight) on each working-copy profile.

Hindsight is run as an external process (hindsight.py -i <profile> -o <out> -f sqlite)
so its own logging and dependencies stay isolated from browserecon. Output, log and temp files
all go inside the case folder.
"""
from __future__ import annotations

import sqlite3
import subprocess
import sys
from pathlib import Path

from ..case import Case
from ..compare import working_profiles
from ..hashing import sha256_file
from .deps import detect_hindsight

BROWSER_ARG = {"chrome": "Chrome", "edge": "Edge"}


def build_command(exe: str, profile_dir: Path, out_base: Path, browser: str) -> list[str]:
    cmd = [exe] if not exe.lower().endswith(".py") else [sys.executable, exe]
    return cmd + ["-i", str(profile_dir), "-o", str(out_base), "-f", "sqlite",
                  "-b", BROWSER_ARG[browser], "-t", "UTC",
                  "-l", str(out_base.parent / "hindsight.log"),
                  "--temp_dir", str(out_base.parent / "temp")]


def summarize_output(db: Path) -> dict:
    """Record counts by timeline type from Hindsight's SQLite output."""
    con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True)
    try:
        rows = con.execute("SELECT type, COUNT(*) FROM timeline GROUP BY type ORDER BY 2 DESC").fetchall()
        return {t or "unknown": n for t, n in rows}
    except sqlite3.Error as exc:
        return {"error": str(exc)}
    finally:
        con.close()


def run(case: Case, timeout: int = 3600) -> dict:
    dep = detect_hindsight()
    log = case.custody
    if not dep.available or not dep.location:
        log.log("hindsight.skipped", details={"reason": "not installed", "hint": dep.hint}, level="WARN")
        return {"status": "not_run", "reason": f"Hindsight not found ({dep.hint})", "profiles": {}}

    results: dict[str, dict] = {}
    for browser, dirs in working_profiles(case).items():
        for prof in dirs:
            out_dir = case.out("hindsight", f"{browser}_{prof.name}")
            out_base = out_dir / "hindsight"
            cmd = build_command(dep.location, prof, out_base, browser)
            log.log("hindsight.start", target=str(prof), details={"cmd": cmd, "version": dep.version})
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
                (out_dir / "stdout.txt").write_text(proc.stdout or "", encoding="utf-8")
                (out_dir / "stderr.txt").write_text(proc.stderr or "", encoding="utf-8")
                rc = proc.returncode
            except (OSError, subprocess.TimeoutExpired) as exc:
                log.log("hindsight.error", target=str(prof), details={"error": str(exc)}, level="ERROR")
                results[f"{browser}/{prof.name}"] = {"status": "error", "error": str(exc)}
                continue
            db = out_base.with_suffix(".sqlite")
            entry = {"status": "ok" if rc == 0 and db.exists() else "error", "returncode": rc,
                     "output": str(db) if db.exists() else None}
            if db.exists():
                entry["sha256"] = sha256_file(db)
                entry["summary"] = summarize_output(db)
            results[f"{browser}/{prof.name}"] = entry
            log.log("hindsight.done", target=str(prof), details=entry,
                    level="INFO" if entry["status"] == "ok" else "ERROR")
    return {"status": "ran", "version": dep.version, "profiles": results}
