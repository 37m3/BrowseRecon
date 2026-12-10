"""Streaming URL / SQLite-signature scanner used by the memory and disk modules."""
from __future__ import annotations

import re
from collections import Counter
from typing import BinaryIO, Iterable

# Apostrophes are left out on purpose: they are legal in URLs but rare, and in memory
# they usually separate neighbouring strings, which otherwise get glued onto the URL.
URL_ASCII = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]{4,2048}")
URL_UTF16 = re.compile(rb"h\x00t\x00t\x00p\x00(?:s\x00)?:\x00/\x00/\x00"
                       rb"(?:[A-Za-z0-9\-._~:/?#\[\]@!$&()*+,;=%]\x00){4,2048}")
SQLITE_MAGIC = b"SQLite format 3\x00"
TRAIL = ".,;:]'\""
CHUNK = 8 * 1024 * 1024
OVERLAP = 4096


def _clean(url: str) -> str | None:
    url = url.rstrip(TRAIL)
    # Drop a trailing ")" only when it has no matching "(" in the URL,
    # so "wiki/Volatility_(software)" keeps its parenthesis but "(see http://a.com/x)" does not.
    while url.endswith(")") and url.count(")") > url.count("("):
        url = url[:-1].rstrip(TRAIL)
    host = url.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0]
    if "." not in host and not host.startswith("localhost"):
        return None
    return url


def scan_stream(fh: BinaryIO, chunk: int = CHUNK) -> tuple[Counter, int]:
    """Return (Counter of URLs, number of SQLite headers) for a binary stream."""
    urls: Counter = Counter()
    sqlite_hits = 0
    ov = min(OVERLAP, chunk // 2)   # keep chunk >> OVERLAP so long URLs are not cut
    tail = b""
    while True:
        buf = fh.read(chunk)
        if not buf and not tail:
            break
        data = tail + buf
        # Only count matches that start in the non-overlap region to avoid double counting.
        # An empty read flushes the held-back overlap (stream length a multiple of chunk).
        full = len(buf) == chunk
        limit = len(data) - ov if full else len(data)
        for rx, enc in ((URL_ASCII, "ascii"), (URL_UTF16, "utf-16-le")):
            for m in rx.finditer(data):
                if m.start() >= limit:
                    continue
                u = _clean(m.group().decode(enc, errors="ignore"))
                if u:
                    urls[u] += 1
        pos = data.find(SQLITE_MAGIC)
        while 0 <= pos < limit:
            sqlite_hits += 1
            pos = data.find(SQLITE_MAGIC, pos + 1)
        if not full:
            break
        tail = data[limit:]
    return urls, sqlite_hits


def domain(url: str) -> str:
    return url.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].lower()


def top_domains(urls: Iterable[str] | Counter, n: int = 25) -> list[tuple[str, int]]:
    c: Counter = Counter()
    items = urls.items() if isinstance(urls, Counter) else ((u, 1) for u in urls)
    for u, k in items:
        c[domain(u)] += k
    return c.most_common(n)
