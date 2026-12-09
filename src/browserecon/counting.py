"""Read-only record counters. These run on working/ copies and cross-check Hindsight."""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path

from .artifacts import ARTIFACTS, Artifact


@dataclass
class CountResult:
    artifact: str
    rel_path: str | None
    exists: bool
    count: int | None = None
    extra: dict[str, int] = field(default_factory=dict)
    error: str | None = None


def open_sqlite(path: Path) -> sqlite3.Connection:
    """Open a *working copy* with query_only so no write can be made.

    Not opened with immutable=1, so committed pages in a copied -wal file are still read.
    """
    con = sqlite3.connect(f"file:{path.as_posix()}?mode=rw", uri=True, timeout=5)
    con.execute("PRAGMA query_only = ON")
    return con


def _first_existing(profile_dir: Path, art: Artifact) -> str | None:
    for rel in art.paths:
        if (profile_dir / rel).exists():
            return rel
    return None


def count_bookmarks(path: Path) -> tuple[int, dict[str, int]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    urls = folders = 0

    def walk(node):
        nonlocal urls, folders
        if node.get("type") == "url":
            urls += 1
        elif node.get("type") == "folder":
            folders += 1
        for c in node.get("children", []) or []:
            walk(c)

    for root in (data.get("roots") or {}).values():
        if isinstance(root, dict):
            walk(root)
    return urls, {"folders": folders}


def count_cache(path: Path) -> int:
    skip = {"index", "the-real-index"}
    n = 0
    for p in path.rglob("*"):
        if p.is_file() and p.name not in skip and "index-dir" not in p.parts:
            n += 1
    return n


def count_sessions(path: Path) -> int:
    if path.is_file():
        return 1
    return sum(1 for p in path.iterdir() if p.is_file() and (p.name.startswith(("Session_", "Tabs_"))))


def list_extensions(path: Path) -> list[dict]:
    out = []
    for ext_dir in sorted(p for p in path.iterdir() if p.is_dir() and p.name != "Temp"):
        versions = sorted(v for v in ext_dir.iterdir() if v.is_dir())
        name = version = None
        if versions:
            mf = versions[-1] / "manifest.json"
            if mf.exists():
                try:
                    m = json.loads(mf.read_text(encoding="utf-8-sig", errors="replace"))
                    name, version = m.get("name"), m.get("version")
                except ValueError:
                    pass
        out.append({"id": ext_dir.name, "name": name, "version": version})
    return out


def count_artifact(profile_dir: Path, art: Artifact) -> CountResult:
    rel = _first_existing(profile_dir, art)
    if rel is None:
        return CountResult(art.key, None, False)
    path = profile_dir / rel
    res = CountResult(art.key, rel, True)
    try:
        if art.kind == "sqlite":
            con = open_sqlite(path)
            try:
                res.count = con.execute(art.query).fetchone()[0]
                for label, q in art.extra_queries:
                    try:
                        res.extra[label] = con.execute(q).fetchone()[0]
                    except sqlite3.Error:
                        pass  # table absent in this browser version
            finally:
                con.close()
        elif art.key == "bookmarks":
            res.count, res.extra = count_bookmarks(path)
        elif art.key == "cache":
            res.count = count_cache(path)
        elif art.key == "sessions":
            res.count = count_sessions(path)
        elif art.key == "extensions":
            res.count = len(list_extensions(path))
    except (sqlite3.Error, OSError, ValueError) as exc:
        res.error = f"{type(exc).__name__}: {exc}"
    return res


def count_profile(profile_dir: Path, browser: str) -> dict[str, CountResult]:
    return {a.key: count_artifact(profile_dir, a) for a in ARTIFACTS if browser in a.browsers}
