"""Keyword search over raw bytes: memory dumps, profile files and LevelDB values.

Each keyword is searched case-insensitively as UTF-8/ASCII and as UTF-16LE (how Chromium and
V8 keep most strings in memory). Every hit keeps a short decoded context around it so the
examiner can read what surrounded the keyword (for example the rest of a typed prompt).
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import BinaryIO

CHUNK = 8 * 1024 * 1024
CONTEXT = 120          # characters of context kept on each side of a hit
MAX_HITS = 200         # per keyword per source, after de-duplication


def _ci(ch: str) -> bytes:
    if ch.isalpha() and ch.isascii():
        return b"[" + re.escape(ch.lower()).encode() + re.escape(ch.upper()).encode() + b"]"
    return re.escape(ch.encode("utf-8"))


def _ci16(ch: str) -> bytes:
    if ch.isalpha() and ch.isascii():
        return b"[" + re.escape(ch.lower()).encode() + re.escape(ch.upper()).encode() + b"]\\x00"
    return b"".join(re.escape(bytes([b])) for b in ch.encode("utf-16-le"))


def _printable(s: str) -> str:
    return "".join(c if c.isprintable() else " " for c in s).strip()


@dataclass
class Hit:
    keyword: str
    encoding: str
    offset: int
    context: str


@dataclass
class KeywordScanner:
    keywords: list[str]
    hits: list[Hit] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)

    def __post_init__(self):
        kws = [k for k in dict.fromkeys(k.strip() for k in self.keywords) if k]
        self.keywords = kws
        self._pats = []
        for k in kws:
            self._pats.append((k, "utf-8", re.compile(b"".join(_ci(c) for c in k))))
            self._pats.append((k, "utf-16le", re.compile(b"".join(_ci16(c) for c in k))))
        self._seen: set[tuple[str, str]] = set()
        self._per_kw: Counter = Counter()
        self.max_len = max((len(k.encode("utf-16-le")) for k in kws), default=0)

    def _context(self, data: bytes, start: int, end: int, enc: str) -> str:
        width = CONTEXT * (2 if enc == "utf-16le" else 1)
        a = max(0, start - width)
        if enc == "utf-16le" and (start - a) % 2:
            a += 1
        return _printable(data[a:end + width].decode(enc, errors="replace").replace("�", " "))

    def scan_bytes(self, data: bytes, base: int = 0, limit: int | None = None) -> None:
        for kw, enc, rx in self._pats:
            for m in rx.finditer(data):
                if limit is not None and m.start() >= limit:
                    continue
                self.counts[kw] += 1
                ctx = self._context(data, m.start(), m.end(), enc)
                key = (kw, ctx)
                if key in self._seen or self._per_kw[kw] >= MAX_HITS:
                    continue
                self._seen.add(key)
                self._per_kw[kw] += 1
                self.hits.append(Hit(kw, enc, base + m.start(), ctx))

    def scan_stream(self, fh: BinaryIO, chunk: int = CHUNK) -> None:
        if not self.keywords:
            return
        ov = max(self.max_len + 4 * CONTEXT, 1024)
        pos, tail = 0, b""
        while True:
            buf = fh.read(chunk)
            if not buf:
                if tail:                                # matches held back for the overlap
                    self.scan_bytes(tail, pos - len(tail))
                break
            data = tail + buf
            last = len(buf) < chunk
            limit = None if last else len(data) - ov
            self.scan_bytes(data, pos - len(tail), limit)
            if last:
                break
            tail = data[-ov:]
            pos += len(buf)


def load_keywords(keywords: list[str] | None, keywords_file: str | None) -> list[str]:
    out = list(keywords or [])
    if keywords_file:
        with open(keywords_file, encoding="utf-8-sig") as fh:
            out += [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    return [k for k in dict.fromkeys(out) if k]
