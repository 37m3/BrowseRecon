"""Volatility 3: find Chrome/Edge processes in a memory image and extract URLs from them.

Steps
  1. windows.pslist and windows.psscan (JSON) -> chrome.exe / msedge.exe processes. pslist walks the
     kernel's list of running processes; in an image taken from a live system that list can be cut
     short (it changes while RAM is copied), and in testing pslist lost every process started after
     a point, including the browser that was open. psscan finds process structures by scanning
     memory, so the two are merged. Processes that had already exited are listed but not dumped.
  2. windows.vadinfo --pid N --dump            -> the process's own (user-mode) memory regions.
     (--dump-method memmap uses windows.memmap instead; that also takes in kernel pages shared by
     every process, so the same text, e.g. the clipboard, shows up in every dump.)
  3. stream-scan each dump for URLs (ASCII + UTF-16LE) and, if given, keywords such as words from
     a prompt typed into a web chatbot; hash and (by default) delete dumps
URLs from Incognito / InPrivate windows only ever exist in RAM, so this is where they show up.
"""
from __future__ import annotations

import csv
import json
import os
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
    # Volatility prints file names (e.g. mapped files with non-Latin characters); on a Windows console
    # code page that raised UnicodeEncodeError and stopped the plugin part way, so force UTF-8 output.
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, env=env)


def parse_pslist_json(text: str, found_by: str = "pslist") -> list[dict]:
    """Return [{pid, ppid, name, browser, create_time, exit_time, found_by}] for browser processes."""
    try:
        rows = json.loads(text) if text and text.strip() else []
    except json.JSONDecodeError:
        return []
    out = []
    def walk(items):
        for r in items:
            name = str(r.get("ImageFileName") or "").lower()
            if name in PROC_TO_BROWSER:
                out.append({"pid": r.get("PID"), "ppid": r.get("PPID"), "name": name,
                            "browser": PROC_TO_BROWSER[name], "create_time": r.get("CreateTime"),
                            "exit_time": r.get("ExitTime"), "found_by": [found_by]})
            walk(r.get("__children", []) or [])
    walk(rows if isinstance(rows, list) else [])
    return out


def merge_process_lists(*lists: list[dict]) -> list[dict]:
    """Union by (pid, create_time); keep the order first seen and record which plugins saw each."""
    merged: dict[tuple, dict] = {}
    for lst in lists:
        for p in lst:
            key = (p["pid"], p.get("create_time"))
            if key in merged:
                for f in p["found_by"]:
                    if f not in merged[key]["found_by"]:
                        merged[key]["found_by"].append(f)
                merged[key]["exit_time"] = merged[key].get("exit_time") or p.get("exit_time")
            else:
                merged[key] = dict(p, found_by=list(p["found_by"]))
    return list(merged.values())


DUMP_PLUGINS = {"vad": "windows.vadinfo.VadInfo", "memmap": "windows.memmap.Memmap"}
# Processes found only by psscan cannot be reached with --pid by vadinfo/memmap (they look the PID up
# in pslist), so they are dumped with BrowseRecon's own small plugin (pool scan + vadinfo's dump).
PLUGIN_DIR = Path(__file__).resolve().parent / "volplugins"
SCAN_PLUGIN = "browserecon_vads.ScanVadDump"


def _merge_previous(out_dir: Path, img_hash: str, procs: list[dict], keywords: list[str] | None,
                    per_browser: dict, url_rows: list, kw_rows: list, kw_counts: dict) -> list[int]:
    """A run limited with --browser / --pid keeps the results an earlier run got for the other
    processes of the SAME image, so e.g. a Chrome pass and a later Edge pass end up in one summary.
    Returns the PIDs carried over."""
    prev_path = out_dir / "memory_summary.json"
    if not prev_path.exists():
        return []
    try:
        prev = json.loads(prev_path.read_text(encoding="utf-8"))
    except ValueError:
        return []
    if prev.get("status") != "ran" or prev.get("image_sha256") != img_hash:
        return []
    done = {(q["pid"], q.get("create_time")): q for q in prev.get("processes", [])
            if q.get("status") in ("ok", "partial")}
    carried = []
    for p in procs:
        q = done.get((p["pid"], p.get("create_time")))
        if p.get("status") != "not selected" or not q:
            continue
        for k in ("status", "urls", "dump_files", "dump_bytes", "dump_plugin", "keyword_matches"):
            if k in q:
                p[k] = q[k]
        p["from_previous_run"] = True
        carried.append(p["pid"])
        for k in keywords or []:
            kw_counts[p["browser"]][k] += (q.get("keyword_matches") or {}).get(k, 0)
    if not carried:
        return []
    keep = set(carried)
    upath = out_dir / "memory_urls.csv"
    if upath.exists():
        with open(upath, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                if int(r["pid"]) in keep:
                    n = int(r["hits"] or 1)
                    url_rows.append({"browser": r["browser"], "pid": int(r["pid"]), "url": r["url"], "hits": n})
                    per_browser.setdefault(r["browser"], Counter())[r["url"]] += n
    kpath = out_dir / "memory_keyword_hits.csv"
    if keywords and kpath.exists():
        with open(kpath, newline="", encoding="utf-8") as fh:
            kw_rows += [dict(r, pid=int(r["pid"])) for r in csv.DictReader(fh)
                        if int(r["pid"]) in keep and r["keyword"] in keywords]
    return carried


def run(case: Case, image: str | Path, keep_dumps: bool = False, max_pids: int | None = None,
        timeout: int = 7200, keywords: list[str] | None = None, dump_method: str = "vad",
        psscan: bool = True, browsers: list[str] | None = None, pids: list[int] | None = None,
        merge: bool = True) -> dict:
    log = case.custody
    image = Path(image)
    from .. import demo_memory
    synthetic = demo_memory.is_synthetic(image)
    dep = detect_volatility()
    if synthetic:
        log.log("memory.synthetic", target=str(image), level="WARN", details={
            "note": "SYNTHETIC DEMO IMAGE, not a real memory capture: Volatility is not run; the image's "
                    "process table stands in for pslist/psscan and its blocks for the process dumps"})
    elif not dep.available:
        log.log("memory.skipped", details={"reason": "volatility3 not installed"}, level="WARN")
        return {"status": "not_run", "reason": f"Volatility 3 not found ({dep.hint})"}
    if not image.exists():
        raise FileNotFoundError(image)

    out_dir = case.out("memory")
    img_hash = sha256_file(image)
    log.log("memory.image", target=str(image), details={"sha256": img_hash, "size": image.stat().st_size,
                                                         "volatility3": dep.version})
    base = _vol_cmd(dep.location) + ["-q", "-f", str(image)]
    blocks: dict[int, bytes] = {}
    if synthetic:
        listed, scanned, blocks = demo_memory.read_image(image)
        return _after_listing(case, image, img_hash, dep, listed, scanned if psscan else [], base, out_dir,
                              keep_dumps, max_pids, timeout, keywords, dump_method, browsers, pids, merge,
                              blocks=blocks)

    cmd = base + ["-r", "json", "windows.pslist.PsList"]
    log.log("memory.pslist.start", details={"cmd": cmd})
    proc = _run(cmd, timeout)
    (out_dir / "pslist.json").write_text(proc.stdout or "", encoding="utf-8")
    if proc.returncode != 0:
        log.log("memory.pslist.error", details={"stderr": proc.stderr[-2000:]}, level="ERROR")
        return {"status": "error", "reason": "pslist failed", "stderr": proc.stderr[-2000:],
                "image_sha256": img_hash}
    listed = parse_pslist_json(proc.stdout, "pslist")
    log.log("memory.pslist.done", details={"browser_processes": len(listed)})
    scanned: list[dict] = []
    if psscan:
        cmd = base + ["-r", "json", "windows.psscan.PsScan"]
        log.log("memory.psscan.start", details={"cmd": cmd})
        ps = _run(cmd, timeout)
        (out_dir / "psscan.json").write_text(ps.stdout or "", encoding="utf-8")
        if ps.returncode != 0:
            log.log("memory.psscan.error", details={"stderr": ps.stderr[-2000:]}, level="WARN")
        scanned = parse_pslist_json(ps.stdout, "psscan")
        log.log("memory.psscan.done", details={"browser_processes": len(scanned)})
    return _after_listing(case, image, img_hash, dep, listed, scanned, base, out_dir, keep_dumps, max_pids,
                          timeout, keywords, dump_method, browsers, pids, merge)


def _after_listing(case, image, img_hash, dep, listed, scanned, base, out_dir, keep_dumps, max_pids,
                   timeout, keywords, dump_method, browsers, pids, merge, blocks=None) -> dict:
    log = case.custody
    synthetic = blocks is not None
    procs = merge_process_lists(listed, scanned)
    only_scan = [p["pid"] for p in procs if p["found_by"] == ["psscan"] and not p.get("exit_time")]
    if only_scan:
        log.log("memory.pslist.missed", details={"running_pids_found_only_by_psscan": only_scan}, level="WARN")
    for p in procs:
        if p.get("exit_time"):
            p["status"] = "exited"
    live = []
    for p in procs:
        if p.get("exit_time"):
            continue
        if (browsers and p["browser"] not in browsers) or (pids and p["pid"] not in pids):
            p["status"] = "not selected"
            continue
        live.append(p)
    if browsers or pids:
        log.log("memory.selection", details={"browsers": browsers, "pids": pids,
                                            "selected": [p["pid"] for p in live]})
    if max_pids:
        live = live[:max_pids]
    plugin = DUMP_PLUGINS[dump_method]

    dump_dir = out_dir / "dumps"
    dump_dir.mkdir(exist_ok=True)
    per_browser: dict[str, Counter] = {"chrome": Counter(), "edge": Counter()}
    url_rows = []
    kw_rows: list[dict] = []
    kw_counts: dict[str, dict[str, int]] = {b: {k: 0 for k in keywords or []} for b in ("chrome", "edge")}
    merged = _merge_previous(out_dir, img_hash, procs, keywords, per_browser, url_rows, kw_rows, kw_counts) \
        if merge and (browsers or pids) else []
    if merged:
        log.log("memory.merge", details={"kept_from_previous_run": merged,
                                         "note": "processes not selected now keep their earlier results "
                                                 "for the same image (same SHA-256)"})
    for p in live:
        if synthetic:                  # demo: the image's block for this PID stands in for the dump
            p["dump_plugin"] = "synthetic block (no Volatility)"
            (dump_dir / f"pid.{p['pid']}.synthetic.dmp").write_bytes(blocks.get(p["pid"], b""))
            r = subprocess.CompletedProcess([], 0, "", "")
        elif p["found_by"] == ["psscan"]:
            p["dump_plugin"] = SCAN_PLUGIN
            cmd = base + ["-p", str(PLUGIN_DIR), "-o", str(dump_dir), SCAN_PLUGIN, "--pid", str(p["pid"])]
        else:
            p["dump_plugin"] = plugin
            cmd = base + ["-o", str(dump_dir), plugin, "--pid", str(p["pid"]), "--dump"]
        if not synthetic:
            r = _run(cmd, timeout)
        dumps = sorted(dump_dir.glob(f"pid.{p['pid']}.*"))
        if not dumps:
            p["status"] = "dump_failed"
            log.log("memory.dump.failed", details={"pid": p["pid"], "returncode": r.returncode,
                                                  "stderr": (r.stderr or "")[-1000:]}, level="WARN")
            continue
        if r.returncode != 0:     # stopped part way: scan what was written, and say so
            log.log("memory.dump.partial", details={"pid": p["pid"], "returncode": r.returncode,
                                                   "files": len(dumps), "stderr": (r.stderr or "")[-1000:]},
                    level="WARN")
        p_urls: Counter = Counter()
        p_kw: Counter = Counter()
        p_bytes = 0
        for d in dumps:
            p_bytes += d.stat().st_size
            with open(d, "rb") as fh:
                urls, _ = scan_stream(fh)
            p_urls.update(urls)
            if keywords:
                sc = KeywordScanner(keywords)
                with open(d, "rb") as fh:
                    sc.scan_stream(fh)
                p_kw.update(sc.counts)
                kw_rows += [{"browser": p["browser"], "pid": p["pid"], "keyword": h.keyword,
                             "encoding": h.encoding, "offset": h.offset, "context": h.context,
                             "region": d.name}
                            for h in sc.hits]
            if len(dumps) == 1 or keep_dumps:
                log.log("memory.dump.scanned", target=str(d),
                        details={"pid": p["pid"], "sha256": sha256_file(d), "unique_urls": len(urls),
                                 "kept": keep_dumps})
            if not keep_dumps:
                d.unlink()
        per_browser[p["browser"]].update(p_urls)
        p["urls"] = len(p_urls)
        p["dump_files"] = len(dumps)
        p["dump_bytes"] = p_bytes
        if keywords:
            p["keyword_matches"] = {k: p_kw.get(k, 0) for k in keywords}
            for k in keywords:
                kw_counts[p["browser"]][k] += p_kw.get(k, 0)
        for u, n in p_urls.items():
            url_rows.append({"browser": p["browser"], "pid": p["pid"], "url": u, "hits": n})
        if len(dumps) > 1 and not keep_dumps:
            log.log("memory.dump.scanned", target=str(dump_dir / f"pid.{p['pid']}.*"),
                    details={"pid": p["pid"], "regions": len(dumps), "bytes": p_bytes,
                             "unique_urls": len(p_urls), "kept": False,
                             "note": "region files hashed only when kept (--keep-dumps)"})
        p["status"] = "ok" if r.returncode == 0 else "partial"

    csv_path = out_dir / "memory_urls.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["browser", "pid", "url", "hits"])
        w.writeheader()
        w.writerows(url_rows)
    kw_summary = None
    if keywords:
        kpath = out_dir / "memory_keyword_hits.csv"
        with open(kpath, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=["browser", "pid", "region", "keyword", "encoding", "offset", "context"])
            w.writeheader()
            w.writerows(kw_rows)
        kw_summary = {"keywords": keywords, "matches": kw_counts, "hits": kw_rows[:1000],
                      "csv": str(kpath), "csv_sha256": sha256_file(kpath)}
        log.log("memory.keywords", target=str(kpath),
                details={"keywords": keywords, "matches": kw_counts, "csv_sha256": kw_summary["csv_sha256"]})
    summary = {
        "status": "ran", "image": str(image), "image_sha256": img_hash,
        "version": "not used (synthetic demo image)" if synthetic else dep.version,
        "synthetic": synthetic,
        "dump_method": dump_method, "plugin": "synthetic" if synthetic else plugin,
        "selection": {"browsers": browsers, "pids": pids} if (browsers or pids) else None,
        "processes": procs,
        "browsers": {b: {"unique_urls": len(c), "top_domains": top_domains(c, 20)}
                     for b, c in per_browser.items()},
        "csv": str(csv_path), "csv_sha256": sha256_file(csv_path),
        "keywords": kw_summary,
    }
    (out_dir / "memory_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.log("memory.done", details={b: v["unique_urls"] for b, v in summary["browsers"].items()})
    return summary
