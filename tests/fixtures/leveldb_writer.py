"""Tiny LevelDB writer for tests: one .log journal and/or one .ldb table, enough for the reader."""
from __future__ import annotations

import struct
from pathlib import Path

MAGIC = 0xDB4775248B80FB57


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def snappy_literal(data: bytes) -> bytes:
    """Valid Snappy stream made only of literals (no back-references)."""
    out = bytearray(varint(len(data)))
    for i in range(0, len(data), 65536):
        part = data[i:i + 65536]
        n = len(part) - 1
        if n < 60:
            out.append(n << 2)
        elif n < 256:
            out += bytes([60 << 2, n])
        else:
            out += bytes([61 << 2]) + n.to_bytes(2, "little")
        out += part
    return bytes(out)


def write_log(path: Path, entries: list[tuple[bytes, bytes | None]], seq: int = 1, split: bool = False) -> None:
    batch = bytearray(struct.pack("<QI", seq, len(entries)))
    for k, v in entries:
        if v is None:
            batch += b"\x00" + varint(len(k)) + k
        else:
            batch += b"\x01" + varint(len(k)) + k + varint(len(v)) + v
    batch = bytes(batch)
    if split:
        half = len(batch) // 2
        frags = [(2, batch[:half]), (4, batch[half:])]
    else:
        frags = [(1, batch)]
    data = b"".join(b"\x00\x00\x00\x00" + struct.pack("<HB", len(f), t) + f for t, f in frags)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _block(entries: list[tuple[bytes, bytes]]) -> bytes:
    out = bytearray()
    for k, v in entries:
        out += varint(0) + varint(len(k)) + varint(len(v)) + k + v
    out += struct.pack("<II", 0, 1)                    # one restart point at 0
    return bytes(out)


def write_ldb(path: Path, entries: list[tuple[bytes, bytes | None]], seq: int = 100,
              compress: bool = True) -> None:
    items = []
    for i, (k, v) in enumerate(sorted(entries, key=lambda e: e[0])):
        live = v is not None
        items.append((k + struct.pack("<Q", ((seq + i) << 8) | (1 if live else 0)), v or b""))
    raw = _block(items)
    body = snappy_literal(raw) if compress else raw
    data = bytearray(body + bytes([1 if compress else 0]) + b"\x00" * 4)
    meta_off = len(data)
    meta = _block([])
    data += meta + b"\x00" * 5
    idx_off = len(data)
    idx = _block([(items[-1][0], varint(0) + varint(len(body)))])
    data += idx + b"\x00" * 5
    handles = varint(meta_off) + varint(len(meta)) + varint(idx_off) + varint(len(idx))
    data += handles + b"\x00" * (40 - len(handles)) + struct.pack("<Q", MAGIC)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(data))
    (path.parent / "CURRENT").write_text("MANIFEST-000001\n")
