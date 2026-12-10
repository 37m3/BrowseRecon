"""The Sleuth Kit: deleted browser files and slack space in a disk image.

  mmls                     -> NTFS partition offsets (or use --offset)
  fls -r -d -p -o OFF      -> deleted entries; filtered to Chrome/Edge User Data paths
  icat -o OFF INODE        -> recover each deleted browser file (hashed + logged)
  blkls -s -o OFF          -> file slack, streamed (never stored whole) and scanned for
                              URLs and SQLite headers. Best-effort: fragments only.
  blkls -o OFF             -> unallocated clusters, scanned the same way. On Windows 10/11 NTFS the
                              slack is normally zeroed, so deleted browser data survives here instead.
The image is only ever read. E01 needs a TSK build with libewf.
"""
from __future__ import annotations

import csv
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, asdict
from pathlib import Path

from ..case import Case
from ..hashing import sha256_file
from .urlscan import scan_stream, top_domains

class _ByteMeter:
    """Wraps a binary stream; counts bytes and non-zero bytes as they pass to the scanner.

    Optionally also feeds the bytes (with an overlap, so nothing is cut at a chunk edge) to
    a keyword scanner and to the History-row carver."""
    OVERLAP = 64 * 1024

    def __init__(self, fh, keywords=None, carve: bool = False):
        self.fh, self.total, self.nonzero = fh, 0, 0
        self.kw = keywords
        self.carve = carve
        self.rows: dict[str, dict] = {}
        self._tail, self._base = b"", 0

    def read(self, n: int = -1) -> bytes:
        b = self.fh.read(n)
        self.total += len(b)
        self.nonzero += len(b) - b.count(0)
        if (self.kw or self.carve) and b:
            self._work(b, final=False)
        return b

    def finish(self) -> None:
        if (self.kw or self.carve) and self._tail:
            self._work(b"", final=True)

    def _work(self, chunk: bytes, final: bool) -> None:
        data = self._tail + chunk
        limit = len(data) if final else max(0, len(data) - self.OVERLAP)
        if self.kw:
            self.kw.scan_bytes(data, base=self._base, limit=limit)
        if self.carve and data.count(0) < len(data):
            from ..deleted_history import carve_url_record
            from .urlscan import URL_ASCII
            for m in URL_ASCII.finditer(data, 0, limit):
                rec = carve_url_record(data, m.start())
                if rec and rec["url"] not in self.rows:
                    self.rows[rec["url"]] = {**rec, "offset": self._base + m.start()}
        self._base += limit
        self._tail = data[limit:]


BROWSER_PATTERNS = {
    "chrome": re.compile(r"google/chrome/user data/", re.I),
    "edge": re.compile(r"microsoft/edge/user data/", re.I),
}
# "r/r * 1234-128-1(realloc):\tpath"  or  "r/r * 1234-128-1:\tpath"
FLS_LINE = re.compile(r"^(?P<type>\S+)\s+\*\s+(?P<inode>[\d-]+)(?P<realloc>\(realloc\))?:\s+(?P<path>.+)$")
MMLS_LINE = re.compile(r"^\s*\d+:\s+\S+\s+(?P<start>\d+)\s+(?P<end>\d+)\s+(?P<len>\d+)\s+(?P<desc>.+)$")


@dataclass
class DeletedEntry:
    browser: str
    inode: str
    path: str
    realloc: bool
    file_type: str
    recovered_path: str | None = None
    sha256: str | None = None
    size: int | None = None
    note: str | None = None


def parse_mmls(text: str) -> list[dict]:
    parts = []
    for line in text.splitlines():
        m = MMLS_LINE.match(line)
        if m:
            parts.append({"start": int(m["start"]), "length": int(m["len"]), "desc": m["desc"].strip()})
    return parts


def ntfs_offsets(parts: list[dict]) -> list[int]:
    keys = ("ntfs", "basic data", "0x07")
    return [p["start"] for p in parts if any(k in p["desc"].lower() for k in keys)]


def parse_fls(text: str) -> list[DeletedEntry]:
    out = []
    for line in text.splitlines():
        m = FLS_LINE.match(line.strip())
        if not m:
            continue
        path = m["path"].replace("\\", "/")
        for b, rx in BROWSER_PATTERNS.items():
            if rx.search(path):
                out.append(DeletedEntry(b, m["inode"], path, bool(m["realloc"]), m["type"]))
                break
    return out


def _tool(name: str) -> str | None:
    return shutil.which(name)


def _scan_blkls(case: Case, blkls: str, flags: list[str], label: str, off: int, image: Path,
                out_dir: Path, timeout: int, keywords: list[str] | None = None) -> dict:
    """Stream ``blkls`` output (slack with -s, unallocated clusters without) through the URL scanner."""
    log = case.custody
    cmd = [blkls, *flags, "-o", str(off), str(image)]
    log.log(f"disk.{label}.start", details={"cmd": cmd})
    err_path = out_dir / f"blkls_{label}_stderr_o{off}.txt"
    with open(err_path, "wb") as err:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=err)
        kw = None
        if keywords:
            from ..keywords import KeywordScanner
            kw = KeywordScanner(keywords)
        meter = _ByteMeter(proc.stdout, keywords=kw, carve=True)  # type: ignore[arg-type]
        urls, sqlite_hits = scan_stream(meter)
        meter.finish()
        rc = proc.wait(timeout=timeout)
    summary = {
        "returncode": rc, "bytes": meter.total, "nonzero_bytes": meter.nonzero,
        "unique_urls": len(urls), "sqlite_headers": sqlite_hits, "top_domains": top_domains(urls, 20),
        "note": (f"blkls failed: see {err_path.name}" if rc != 0 else
                 f"{label} is all zeros: nothing to recover" if meter.nonzero == 0 else ""),
    }
    rows = sorted(meter.rows.values(), key=lambda r: (r.get("last_visit_utc") or "~", r["url"]))
    summary["history_rows"] = len(rows)
    rpath = out_dir / f"{label}_history_rows_o{off}.csv"
    with open(rpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["url", "title", "visit_count", "typed_count", "last_visit_utc", "offset"])
        w.writeheader()
        w.writerows(rows)
    summary["history_rows_list"] = rows[:2000]
    if kw is not None:
        summary["keywords"] = {"matches": dict(kw.counts),
                               "hits": [{"keyword": h.keyword, "encoding": h.encoding, "offset": h.offset,
                                         "context": h.context} for h in kw.hits[:500]]}
    upath = out_dir / f"{label}_urls_o{off}.csv"
    with open(upath, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "hits"])
        w.writerows(sorted(urls.items(), key=lambda x: -x[1]))
    log.log(f"disk.{label}.done", details={"offset": off, **{k: v for k, v in summary.items()
                                           if k not in ("history_rows_list", "keywords")},
                                           "keyword_matches": (summary.get("keywords") or {}).get("matches"),
                                           "csv_sha256": sha256_file(upath), "rows_csv_sha256": sha256_file(rpath)})
    return summary


def run(case: Case, image: str | Path, offset: int | None = None, recover_realloc: bool = False,
        slack: bool = True, unallocated: bool = True, timeout: int = 7200,
        keywords: list[str] | None = None) -> dict:
    log = case.custody
    image = Path(image)
    tools = {t: _tool(t) for t in ("mmls", "fls", "icat", "blkls")}
    if not tools["fls"] or not tools["icat"]:
        log.log("disk.skipped", details={"reason": "Sleuth Kit not on PATH"}, level="WARN")
        return {"status": "not_run", "reason": "The Sleuth Kit (fls/icat) not found on PATH"}
    if not image.exists():
        raise FileNotFoundError(image)

    out_dir = case.out("disk")
    img_hash = sha256_file(image)
    log.log("disk.image", target=str(image), details={"sha256": img_hash, "size": image.stat().st_size})

    if offset is not None:
        offsets = [offset]
    elif tools["mmls"]:
        r = subprocess.run([tools["mmls"], str(image)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
        (out_dir / "mmls.txt").write_text(r.stdout, encoding="utf-8")
        parts = parse_mmls(r.stdout) if r.returncode == 0 else []
        offsets = ntfs_offsets(parts) or ([0] if r.returncode != 0 else [p["start"] for p in parts])
        log.log("disk.mmls", details={"partitions": parts, "offsets": offsets})
    else:
        offsets = [0]

    deleted: list[DeletedEntry] = []
    slack_summary: dict = {}
    unalloc_summary: dict = {}
    for off in offsets:
        cmd = [tools["fls"], "-r", "-d", "-p", "-o", str(off), str(image)]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")
        (out_dir / f"fls_deleted_o{off}.txt").write_text(r.stdout, encoding="utf-8")
        log.log("disk.fls", details={"cmd": cmd, "returncode": r.returncode})
        if r.returncode != 0:
            continue
        entries = parse_fls(r.stdout)
        rec_dir = out_dir / "recovered" / f"o{off}"
        for e in entries:
            if e.file_type.startswith("d"):
                continue
            if e.realloc and not recover_realloc:
                e.note = "MFT entry reallocated: content belongs to another file; not recovered"
                deleted.append(e)
                continue
            dst = rec_dir / e.browser / e.path.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            with open(dst, "wb") as fh:
                rr = subprocess.run([tools["icat"], "-o", str(off), str(image), e.inode],
                                    stdout=fh, stderr=subprocess.PIPE, timeout=timeout)
            if rr.returncode == 0 and dst.stat().st_size > 0:
                e.recovered_path, e.size, e.sha256 = str(dst), dst.stat().st_size, sha256_file(dst)
                log.log("disk.recover", target=e.path, details={"inode": e.inode, "sha256": e.sha256,
                                                               "size": e.size, "out": str(dst)})
            else:
                e.note = "icat returned no data (clusters overwritten or unallocated)"
                dst.unlink(missing_ok=True)
            deleted.append(e)

        if slack and tools["blkls"]:
            slack_summary[str(off)] = _scan_blkls(case, tools["blkls"], ["-s"], "slack", off, image,
                                                  out_dir, timeout, keywords)
        if unallocated and tools["blkls"]:
            unalloc_summary[str(off)] = _scan_blkls(case, tools["blkls"], [], "unallocated", off,
                                                    image, out_dir, timeout, keywords)

    dpath = out_dir / "deleted_browser_files.csv"
    with open(dpath, "w", newline="", encoding="utf-8") as fh:
        fields = list(DeletedEntry.__dataclass_fields__)
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(asdict(e) for e in deleted)
    summary = {
        "status": "ran", "image": str(image), "image_sha256": img_hash, "offsets": offsets,
        "deleted": [asdict(e) for e in deleted],
        "deleted_counts": {b: sum(1 for e in deleted if e.browser == b) for b in BROWSER_PATTERNS},
        "recovered_counts": {b: sum(1 for e in deleted if e.browser == b and e.recovered_path)
                             for b in BROWSER_PATTERNS},
        "slack": slack_summary,
        "unallocated": unalloc_summary,
        "keywords": keywords or [],
    }
    (out_dir / "disk_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.log("disk.done", details={"deleted_counts": summary["deleted_counts"],
                                  "recovered_counts": summary["recovered_counts"]})
    return summary
