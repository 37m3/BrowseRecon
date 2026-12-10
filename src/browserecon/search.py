"""Keyword search over the acquired profile copies (working/).

Every file is scanned as raw bytes. LevelDB folders (Local Storage, Session Storage, IndexedDB)
are also decoded record by record, because their older data sits in Snappy-compressed blocks that
a raw scan cannot read. Hits are written to output/analysis/keyword_hits.csv.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .case import Case
from .compare import working_profiles
from .hashing import sha256_file
from .keywords import KeywordScanner
from .leveldb import is_leveldb_dir, read_dir

FIELDS = ["source", "browser", "profile", "file", "method", "keyword", "encoding", "offset", "context"]


def _rows(scanner: KeywordScanner, base: dict) -> list[dict]:
    rows = [{**base, "keyword": h.keyword, "encoding": h.encoding, "offset": h.offset, "context": h.context}
            for h in scanner.hits]
    scanner.hits.clear()
    return rows


def search_profiles(case: Case, keywords: list[str]) -> dict:
    rows: list[dict] = []
    totals: dict[str, int] = {k: 0 for k in keywords}
    for browser, dirs in working_profiles(case).items():
        for prof in dirs:
            for f in sorted(p for p in prof.rglob("*") if p.is_file()):
                rel = str(f.relative_to(prof))
                sc = KeywordScanner(keywords)
                with open(f, "rb") as fh:
                    sc.scan_stream(fh)
                for k, n in sc.counts.items():
                    totals[k] += n
                rows += _rows(sc, {"source": "profile", "browser": browser, "profile": prof.name,
                                   "file": rel, "method": "raw"})
            for d in sorted(p for p in prof.rglob("*") if is_leveldb_dir(p)):
                sc = KeywordScanner(keywords)
                for r in read_dir(d):
                    if r.compressed:                # uncompressed data was already seen by the raw scan
                        sc.scan_bytes(r.key + b"\x00" + r.value)
                for k, n in sc.counts.items():
                    totals[k] += n
                rows += _rows(sc, {"source": "profile", "browser": browser, "profile": prof.name,
                                   "file": str(d.relative_to(prof)), "method": "leveldb (decompressed)"})
    out = case.out("analysis")
    cpath = out / "keyword_hits.csv"
    with open(cpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    summary = {"keywords": keywords, "total_matches": totals,
               "files_with_hits": len({(r["browser"], r["profile"], r["file"]) for r in rows}),
               "hits": rows[:2000], "csv": str(cpath), "csv_sha256": sha256_file(cpath)}
    (out / "keyword_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    case.custody.log("search.profiles", target=str(cpath),
                     details={"keywords": keywords, "matches": totals, "csv_sha256": summary["csv_sha256"]})
    return summary
