"""SYNTHETIC memory image for demonstrations. NOT A REAL MEMORY CAPTURE.

A real capture takes 35-60 minutes to analyse with Volatility 3. For a demo, `browserecon memory
--demo` writes a small file in BrowseRecon's own made-up format and analyses it in seconds:

    BROWSERECON-SYNTHETIC-MEMORY-DEMO v1 / NOT A REAL MEMORY CAPTURE   (magic line)
    one JSON line: the process table (what pslist / psscan would report)
    for each process: a fixed-size block of bytes standing in for its memory

Volatility is NOT run on it (it is not a Windows memory image). Instead the process table stands in
for pslist/psscan and each block stands in for a vadinfo dump; everything after that (URL and
keyword scanning, per-browser counts, CSVs, report, export) is the real BrowseRecon code path.
Every output says SYNTHETIC: the image file name, memory_summary.json ("synthetic": true), the
custody log (memory.synthetic, level WARN), the report's memory section and the Findings tab.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

MAGIC = b"BROWSERECON-SYNTHETIC-MEMORY-DEMO v1 / NOT A REAL MEMORY CAPTURE\n"
BLOCK = 256 * 1024
DEMO_KEYWORDS = ["synthetic demo prompt", "demo-incognito"]

# (pid, ppid, name, created, exited, found_by, strings placed in its memory)
PROCESSES = [
    (4120, 900, "chrome.exe", "2026-12-10T09:00:01+00:00", None, ["pslist", "psscan"], [
        "https://chatgpt.com/c/0000demo-0000-4000-8000-synthetic001",
        "https://www.google.com/search?q=synthetic+demo+search",
        "https://en.wikipedia.org/wiki/Digital_forensics",
        '{"prompt":"Explain how NTFS stores deleted files (synthetic demo prompt)","model":"demo"}']),
    (4388, 4120, "chrome.exe", "2026-12-10T09:00:03+00:00", None, ["pslist", "psscan"], [
        "https://private-demo.example.org/demo-incognito-only-page",
        "https://chatgpt.com/backend-api/conversation",
        '{"prompt":"List five browser artifacts for an investigation (synthetic demo prompt)"}']),
    (4720, 4120, "chrome.exe", "2026-12-10T09:05:00+00:00", "2026-12-10T09:20:00+00:00", ["psscan"], []),
    (5200, 900, "msedge.exe", "2026-12-10T09:10:00+00:00", None, ["pslist", "psscan"], [
        "https://www.bing.com/search?q=synthetic+demo+edge+search",
        "https://copilot.microsoft.com/chats/demo-synthetic",
        "https://learn.microsoft.com/en-us/windows/win32/fileio/master-file-table"]),
    (5344, 5200, "msedge.exe", "2026-12-10T09:10:02+00:00", None, ["psscan"], [
        "https://inprivate-demo.example.net/demo-incognito-edge-page",
        '{"prompt":"What is a Volume Shadow Copy? (synthetic demo prompt)"}']),
]


def _block(strings: list[str], seed: int) -> bytes:
    rnd = random.Random(seed)
    buf = bytearray(rnd.getrandbits(8) if i % 7 else 0 for i in range(BLOCK))
    pos = 4096
    for rep in range(3):
        for s in strings:
            enc = s.encode("utf-16-le") if rep == 1 else s.encode("utf-8")
            enc = b"\x00\x00" + enc + b"\x00\x00"
            buf[pos:pos + len(enc)] = enc
            pos += len(enc) + rnd.randint(500, 4000)
    return bytes(buf)


def make_image(path: str | Path) -> Path:
    """Write the synthetic demo image (about 1.3 MB). Same content every time."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    table = [{"PID": pid, "PPID": ppid, "ImageFileName": name, "CreateTime": created, "ExitTime": exited,
              "found_by": found}
             for pid, ppid, name, created, exited, found, _ in PROCESSES]
    with open(path, "wb") as fh:
        fh.write(MAGIC)
        fh.write(json.dumps({"note": "SYNTHETIC DEMO DATA - not a real memory capture", "processes": table}).encode() + b"\n")
        for pid, *_rest, strings in PROCESSES:
            fh.write(_block(strings, pid))
    return path


def is_synthetic(path: str | Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def read_image(path: str | Path) -> tuple[list[dict], list[dict], dict[int, bytes]]:
    """(pslist-like rows, psscan-like rows, pid -> memory block)."""
    with open(path, "rb") as fh:
        fh.readline()
        meta = json.loads(fh.readline())
        blocks = {}
        for p in meta["processes"]:
            blocks[p["PID"]] = fh.read(BLOCK)

    def rows(plugin):
        return [{"pid": p["PID"], "ppid": p["PPID"], "name": p["ImageFileName"],
                 "browser": {"chrome.exe": "chrome", "msedge.exe": "edge"}[p["ImageFileName"]],
                 "create_time": p["CreateTime"], "exit_time": p["ExitTime"], "found_by": [plugin]}
                for p in meta["processes"] if plugin in p["found_by"]]
    return rows("pslist"), rows("psscan"), blocks
