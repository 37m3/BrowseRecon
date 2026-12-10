"""Minimal read-only LevelDB reader (pure Python) for Chromium's Local Storage, Session Storage
and IndexedDB folders.

Reads both file kinds a LevelDB folder holds:
  *.log  write-ahead journal: recent writes, uncompressed, including deleted keys
  *.ldb  sorted tables: older data, blocks usually Snappy-compressed
Records are yielded as stored, newest and older versions alike, so values that were overwritten
or deleted can still be seen until compaction removes them. Files are only ever opened for reading.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

LOG_BLOCK = 32768
TABLE_MAGIC = 0xDB4775248B80FB57


@dataclass
class Record:
    key: bytes
    value: bytes
    seq: int | None
    live: bool          # False = deletion marker (value is empty)
    file: str
    origin: str         # "log" or "ldb"
    compressed: bool = False   # came from a Snappy-compressed table block


def _varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated varint")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint too long")


def snappy_decompress(data: bytes) -> bytes:
    """Raw (block) Snappy format, as LevelDB uses it."""
    length, pos = _varint(data, 0)
    out = bytearray()
    n = len(data)
    while pos < n:
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:                                   # literal
            ln = tag >> 2
            if ln >= 60:
                extra = ln - 59
                ln = int.from_bytes(data[pos:pos + extra], "little")
                pos += extra
            ln += 1
            out += data[pos:pos + ln]
            pos += ln
            continue
        if kind == 1:                                   # copy, 1-byte offset
            ln = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | data[pos]
            pos += 1
        elif kind == 2:                                 # copy, 2-byte offset
            ln = (tag >> 2) + 1
            off = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
        else:                                           # copy, 4-byte offset
            ln = (tag >> 2) + 1
            off = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
        if off == 0 or off > len(out):
            raise ValueError("bad snappy offset")
        start = len(out) - off
        for i in range(ln):                             # may overlap, so byte by byte
            out.append(out[start + i])
    if len(out) != length:
        raise ValueError("snappy length mismatch")
    return bytes(out)


# ----- .log (journal) ---------------------------------------------------------------------------

def _log_payloads(data: bytes) -> Iterator[bytes]:
    pos, pending = 0, bytearray()
    while pos + 7 <= len(data):
        block_left = LOG_BLOCK - (pos % LOG_BLOCK)
        if block_left < 7:                              # trailer padding
            pos += block_left
            continue
        length, rtype = struct.unpack_from("<HB", data, pos + 4)
        frag = data[pos + 7:pos + 7 + length]
        pos += 7 + length
        if rtype == 0 and length == 0:                  # zero padding / preallocated space
            pos += block_left - 7
            continue
        if rtype == 1:                                  # FULL
            yield bytes(frag)
        elif rtype == 2:                                # FIRST
            pending = bytearray(frag)
        elif rtype == 3:                                # MIDDLE
            pending += frag
        elif rtype == 4:                                # LAST
            pending += frag
            yield bytes(pending)
            pending = bytearray()


def read_log(path: Path) -> Iterator[Record]:
    data = path.read_bytes()
    for batch in _log_payloads(data):
        if len(batch) < 12:
            continue
        seq, count = struct.unpack_from("<QI", batch, 0)
        pos = 12
        try:
            for i in range(count):
                vtype = batch[pos]
                pos += 1
                kl, pos = _varint(batch, pos)
                key = batch[pos:pos + kl]
                pos += kl
                if vtype == 1:
                    vl, pos = _varint(batch, pos)
                    val = batch[pos:pos + vl]
                    pos += vl
                    yield Record(key, val, seq + i, True, path.name, "log")
                else:
                    yield Record(key, b"", seq + i, False, path.name, "log")
        except (IndexError, ValueError):
            continue                                    # torn write at the end of the journal


# ----- .ldb (sorted table) ----------------------------------------------------------------------

def _read_block(data: bytes, offset: int, size: int) -> tuple[bytes, bool]:
    raw = data[offset:offset + size]
    ctype = data[offset + size] if offset + size < len(data) else 0
    return (snappy_decompress(raw), True) if ctype == 1 else (raw, False)


def _block_entries(block: bytes) -> Iterator[tuple[bytes, bytes]]:
    if len(block) < 4:
        return
    nrest = struct.unpack_from("<I", block, len(block) - 4)[0]
    end = len(block) - 4 - 4 * nrest
    pos, last = 0, b""
    while 0 <= pos < end:
        shared, pos = _varint(block, pos)
        non_shared, pos = _varint(block, pos)
        vlen, pos = _varint(block, pos)
        key = last[:shared] + block[pos:pos + non_shared]
        pos += non_shared
        yield key, block[pos:pos + vlen]
        pos += vlen
        last = key


def read_ldb(path: Path) -> Iterator[Record]:
    data = path.read_bytes()
    if len(data) < 48 or struct.unpack_from("<Q", data, len(data) - 8)[0] != TABLE_MAGIC:
        return
    footer = data[-48:]
    _, p = _varint(footer, 0)                           # metaindex offset
    _, p = _varint(footer, p)                           # metaindex size
    idx_off, p = _varint(footer, p)
    idx_size, p = _varint(footer, p)
    for _, handle in _block_entries(_read_block(data, idx_off, idx_size)[0]):
        off, q = _varint(handle, 0)
        size, _ = _varint(handle, q)
        try:
            block, compressed = _read_block(data, off, size)
        except ValueError:
            continue
        for ikey, val in _block_entries(block):
            if len(ikey) < 8:
                continue
            tag = struct.unpack_from("<Q", ikey, len(ikey) - 8)[0]
            live = (tag & 0xFF) == 1
            yield Record(ikey[:-8], val if live else b"", tag >> 8, live, path.name, "ldb", compressed)


def is_leveldb_dir(path: Path) -> bool:
    return path.is_dir() and (path / "CURRENT").exists() and any(
        p.suffix in (".ldb", ".log") for p in path.iterdir())


def read_dir(path: Path) -> Iterator[Record]:
    """Every record in a LevelDB folder, journal first (newest), then tables."""
    files = [(f, read_log) for f in sorted(path.glob("*.log"))] + \
            [(f, read_ldb) for f in sorted(path.glob("*.ldb")) + sorted(path.glob("*.sst"))]
    for f, reader in files:
        try:
            yield from reader(f)
        except (ValueError, IndexError, struct.error, OSError):
            continue                                    # damaged file: keep what was read so far
