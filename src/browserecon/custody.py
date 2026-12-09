"""Append-only, hash-chained chain-of-custody log (JSON Lines).

Each entry stores the SHA-256 of the previous line (``prev_hash``) and of its own
canonical content (``entry_hash``). Editing, reordering or deleting any line breaks
the chain, which ``verify_chain`` detects. The file is only ever opened in "a" mode.
"""
from __future__ import annotations

import getpass
import json
import os
import platform
import socket
import sys
from pathlib import Path
from typing import Any

from . import __version__, TOOL_NAME
from .hashing import sha256_bytes
from .timeutil import utc_now_iso

GENESIS = "0" * 64


def _canonical(entry: dict[str, Any]) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def environment_info() -> dict[str, Any]:
    from .integrations.deps import detect_all

    return {
        "tool": f"{TOOL_NAME} {__version__}",
        "python": platform.python_version(),
        "os": platform.platform(),
        "host": socket.gethostname(),
        "os_user": _safe_user(),
        "dependencies": {name: d.version if d.available else None for name, d in detect_all().items()},
    }


def _safe_user() -> str | None:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover
        return None


class CustodyLog:
    def __init__(self, path: str | Path, case_id: str, examiner: str):
        self.path = Path(path)
        self.case_id = case_id
        self.examiner = examiner
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _last(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last_line = b""
        with open(self.path, "rb") as fh:
            for line in fh:
                if line.strip():
                    last_line = line
        rec = json.loads(last_line)
        return int(rec["seq"]), rec["entry_hash"]

    def log(self, action: str, target: str | None = None, details: dict[str, Any] | None = None,
            env: bool = False, level: str = "INFO") -> dict[str, Any]:
        seq, prev = self._last()
        entry: dict[str, Any] = {
            "seq": seq + 1,
            "utc": utc_now_iso(),
            "case_id": self.case_id,
            "examiner": self.examiner,
            "level": level,
            "action": action,
            "target": target,
            "details": details or {},
            "prev_hash": prev,
        }
        if env:
            entry["env"] = environment_info()
        entry["entry_hash"] = sha256_bytes(_canonical(entry))
        line = json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n"
        # Append-only: "a" mode never truncates or seeks backwards.
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
        return entry


def read_entries(path: str | Path) -> list[dict[str, Any]]:
    p = Path(path)
    if not p.exists():
        return []
    with open(p, "r", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def verify_chain(path: str | Path) -> tuple[bool, list[str]]:
    """Return (ok, problems)."""
    problems: list[str] = []
    prev = GENESIS
    expected_seq = 1
    try:
        entries = read_entries(path)
    except json.JSONDecodeError as exc:
        return False, [f"Log is not valid JSON Lines: {exc}"]
    for e in entries:
        stored = e.get("entry_hash")
        body = {k: v for k, v in e.items() if k != "entry_hash"}
        if e.get("seq") != expected_seq:
            problems.append(f"seq {e.get('seq')}: expected {expected_seq} (line missing or reordered)")
        if e.get("prev_hash") != prev:
            problems.append(f"seq {e.get('seq')}: prev_hash does not match previous entry")
        if sha256_bytes(_canonical(body)) != stored:
            problems.append(f"seq {e.get('seq')}: entry_hash mismatch (entry modified)")
        prev = stored
        expected_seq = (e.get("seq") or expected_seq) + 1
    return not problems, problems


def log_command(log: CustodyLog, argv: list[str] | None = None) -> None:
    log.log("cli.invoke", details={"argv": argv if argv is not None else sys.argv})
