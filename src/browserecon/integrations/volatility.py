"""Volatility 3: find Chrome/Edge processes in a memory image and extract URLs from them.

Steps
  1. windows.pslist (JSON renderer)        -> PIDs of chrome.exe / msedge.exe
  2. windows.memmap --pid N --dump         -> per-process memory dump
  3. stream-scan each dump for URLs (ASCII + UTF-16LE) and, if given, keywords such as words from
     a prompt typed into a web chatbot; hash and (by default) delete dumps
URLs from Incognito / InPrivate windows only ever exist in RAM, so this is where they show up.
"""
from __future__ import annotations

import csv
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path

from ..case import Case
from ..hashing import sha256_file
from .deps import detect_volatility
from ..keywords import KeywordScanner
from .urlscan import scan_stream, top_domains

PROC_TO_BROWSER = {"chrome.exe": "chrome", "msedge.exe": "edge"}


def _vol_cmd(exe: str | None) -> list[str]:
    if exe and exe.lower().endswith(".py"):
        return [sys.executable, exe]
    if exe:
        return [exe]
    return [sys.executable, "-m", "volatility3.cli"]


def _run(cmd: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def parse_pslist_json(text: str) -> list[dict]:
    """Return [{pid, ppid, name, browser, create_time}] for browser processes."""
    rows = json.loads(text)
    out = []
    def walk(items):
        for r in items:
            name = str(r.get("ImageFileName") or "").lower()
            if name in PROC_TO_BROWSER:
                out.append({"pid": r.get("PID"), "ppid": r.get("PPID"), "name": name,
                            "browser": PROC_TO_BROWSER[name], "create_time": r.get("CreateTime")})
            walk(r.get("__children", []) or [])
    walk(rows if isinstance(rows, list) else [])
    return out


def run(case: Case, image: str | Path, keep_dumps: bool = False, max_pids: int | None = None,
        timeout: int = 7200, keywords: list[str] | None = None) -> dict:
    log = case.custody
    image = Path(image)
    dep = detect_volatility()
    if not dep.available:
        log.log("memory.skipped", details={"reason": "volatility3 not installed"}, level="WARN")
        return {"status": "not_run", "reason": f"Volatility 3 not found ({dep.hint})"}
    if not image.exists():
        raise FileNotFoundError(image)

    out_dir = case.out("memory")
    img_hash = sha256_file(image)
    log.log("memory.image", target=str(image), details={"sha256": img_hash, "size": image.stat().st_size,
                                                         "volatility3": dep.version})
    base = _vol_cmd(dep.location) + ["-q", "-f", str(image)]

    cmd = base + ["-r", "json", "windows.pslist.PsList"]
    log.log("memory.pslist.start", details={"cmd": cmd})
    proc = _run(cmd, timeout)
    (out_dir / "pslist.json").write_text(proc.stdout or "", encoding="utf-8")
    if proc.returncode != 0:
        log.log("memory.pslist.error", details={"stderr": proc.stderr[-2000:]}, level="ERROR")
        return {"status": "error", "reason": "pslist failed", "stderr": proc.stderr[-2000:],
                "image_sha256": img_hash}
    procs = parse_pslist_json(proc.stdout)
    log.log("memory.pslist.done", details={"browser_processes": len(procs)})
    if max_pids:
        procs = procs[:max_pids]

    dump_dir = out_dir / "dumps"
    dump_dir.mkdir(exist_ok=True)
    per_browser: dict[str, Counter] = {"chrome": Counter(), "edge": Counter()}
    url_rows = []
    kw_rows: list[dict] = []
    kw_counts: dict[str, dict[str, int]] = {b: {k: 0 for k in keywords or []} for b in ("chrome", "edge")}
    for p in procs:
        cmd = base + ["-o", str(dump_dir), "windows.memmap.Memmap", "--pid", str(p["pid"]), "--dump"]
        r = _run(cmd, timeout)
        dumps = list(dump_dir.glob(f"pid.{p['pid']}.*"))
        if r.returncode != 0 or not dumps:
            p["status"] = "dump_failed"
            log.log("memory.dump.failed", details={"pid": p["pid"], "stderr": r.stderr[-1000:]}, level="WARN")
            continue
        for d in dumps:
            p["dump_sha256"] = sha256_file(d)
            with open(d, "rb") as fh:
                urls, _ = scan_stream(fh)
            per_browser[p["browser"]].update(urls)
            p["urls"] = len(urls)
            for u, n in urls.items():
                url_rows.append({"browser": p["browser"], "pid": p["pid"], "url": u, "hits": n})
            if keywords:
                sc = KeywordScanner(keywords)
                with open(d, "rb") as fh:
                    sc.scan_stream(fh)
                for k, n in sc.counts.items():
                    kw_counts[p["browser"]][k] += n
                p["keyword_matches"] = dict(sc.counts)
                kw_rows += [{"browser": p["browser"], "pid": p["pid"], "keyword": h.keyword,
                             "encoding": h.encoding, "offset": h.offset, "context": h.context}
                            for h in sc.hits]
            log.log("memory.dump.scanned", target=str(d),
                    details={"pid": p["pid"], "sha256": p["dump_sha256"], "unique_urls": len(urls),
                             "kept": keep_dumps})
            if not keep_dumps:
                d.unlink()
        p["status"] = "ok"

    csv_path = out_dir / "memory_urls.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["browser", "pid", "url", "hits"])
        w.writeheader()
        w.writerows(url_rows)
    kw_summary = None
    if keywords:
        kpath = out_dir / "memory_keyword_hits.csv"
        with open(kpath, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["browser", "pid", "keyword", "encoding", "offset", "context"])
            w.writeheader()
            w.writerows(kw_rows)
        kw_summary = {"keywords": keywords, "matches": kw_counts, "hits": kw_rows[:1000],
                      "csv": str(kpath), "csv_sha256": sha256_file(kpath)}
        log.log("memory.keywords", target=str(kpath),
                details={"keywords": keywords, "matches": kw_counts, "csv_sha256": kw_summary["csv_sha256"]})
    summary = {
        "status": "ran", "image": str(image), "image_sha256": img_hash, "version": dep.version,
        "processes": procs,
        "browsers": {b: {"unique_urls": len(c), "top_domains": top_domains(c, 20)}
                     for b, c in per_browser.items()},
        "csv": str(csv_path), "csv_sha256": sha256_file(csv_path),
        "keywords": kw_summary,
    }
    (out_dir / "memory_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.log("memory.done", details={b: v["unique_urls"] for b, v in summary["browsers"].items()})
    return summary
