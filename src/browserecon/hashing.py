"""Streaming SHA-256 hashing. Files are only ever opened in binary read mode."""
from __future__ import annotations

import hashlib
from pathlib import Path

CHUNK = 1024 * 1024


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def try_sha256(path: str | Path) -> tuple[str | None, str | None]:
    """Return (hash, error). Locked files on Windows raise PermissionError."""
    try:
        return sha256_file(path), None
    except OSError as exc:
        return None, f"{type(exc).__name__}: {exc}"
