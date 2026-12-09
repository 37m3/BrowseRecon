"""Forensically sound acquisition of browser profiles.

For every file:
  1. SHA-256 of the source           (sha256_pre)
  2. copy source -> evidence/         (byte copy, timestamps preserved)
  3. SHA-256 of the copy             (sha256_copy)
  4. SHA-256 of the source again     (sha256_post)
Status:
  OK              pre == copy == post
  SOURCE_CHANGED  pre != post (the browser wrote to the file during acquisition)
  COPY_MISMATCH   pre == post but copy differs (I/O fault: copy is not trustworthy)
  LOCKED_SKIPPED  source could not be read (locked by a running browser)
  VIA_VSS         read from a Volume Shadow Copy because the live file was locked
Evidence copies are then made read-only and duplicated into working/ for analysis.
"""
from __future__ import annotations

import csv
import json
import os
import shutil
import stat
from dataclasses import dataclass, asdict, field
from pathlib import Path

from .case import Case
from .discovery import Profile, running_browsers
from .hashing import sha256_file, try_sha256
from .timeutil import filetime_ns_to_iso

MANIFEST_FIELDS = [
    "browser", "profile", "relative_path", "source_path", "evidence_path", "size",
    "src_mtime_utc", "src_atime_utc", "src_ctime_utc",
    "sha256_pre", "sha256_copy", "sha256_post", "status", "error",
]
FLAG_STATUSES = {"COPY_MISMATCH", "SOURCE_CHANGED", "LOCKED_SKIPPED"}


class AcquisitionRefused(Exception):
    pass


@dataclass
class FileRecord:
    browser: str
    profile: str
    relative_path: str
    source_path: str
    evidence_path: str
    size: int | None = None
    src_mtime_utc: str | None = None
    src_atime_utc: str | None = None
    src_ctime_utc: str | None = None
    sha256_pre: str | None = None
    sha256_copy: str | None = None
    sha256_post: str | None = None
    status: str = "PENDING"
    error: str | None = None


@dataclass
class AcquisitionResult:
    records: list[FileRecord] = field(default_factory=list)
    profiles: list[dict] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for r in self.records:
            out[r.status] = out.get(r.status, 0) + 1
        return out

    @property
    def flagged(self) -> list[FileRecord]:
        return [r for r in self.records if r.status in FLAG_STATUSES]


def _stat_times(p: Path) -> tuple[int | None, str | None, str | None, str | None]:
    try:
        st = p.stat()
    except OSError:
        return None, None, None, None
    return (st.st_size, filetime_ns_to_iso(st.st_mtime_ns), filetime_ns_to_iso(st.st_atime_ns),
            filetime_ns_to_iso(getattr(st, "st_birthtime_ns", None) or st.st_ctime_ns))


def _long(p: Path) -> Path:
    """Windows extended-length path so deep Cache/Extensions paths over 260 chars still work."""
    if os.name == "nt":
        s = str(Path(p).absolute())
        if not s.startswith("\\\\?\\"):
            return Path("\\\\?\\UNC\\" + s[2:] if s.startswith("\\\\") else "\\\\?\\" + s)
    return Path(p)


def _copy_bytes(src: Path, dst: Path) -> None:
    src, dst = _long(src), _long(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        shutil.copyfileobj(fin, fout, 1024 * 1024)
    try:
        shutil.copystat(src, dst)  # mtime/atime only; never writes to src
    except OSError:
        pass


def make_read_only(p: Path) -> None:
    os.chmod(p, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _iter_files(root: Path, skip_dirs: set[str]):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for f in filenames:
            yield Path(dirpath) / f


def acquire_file(src: Path, dst: Path, rec: FileRecord, shadow=None) -> FileRecord:
    rec.size, rec.src_mtime_utc, rec.src_atime_utc, rec.src_ctime_utc = _stat_times(src)
    read_from = src
    rec.sha256_pre, err = try_sha256(src)
    if err and shadow is not None:
        try:
            read_from = shadow.map_path(src)
            rec.sha256_pre, err = try_sha256(read_from)
        except Exception as exc:  # pragma: no cover - Windows only
            err = f"VSS: {exc}"
    if err:
        rec.status, rec.error = "LOCKED_SKIPPED", err
        return rec
    try:
        _copy_bytes(read_from, dst)
    except OSError as exc:
        rec.status, rec.error = "LOCKED_SKIPPED", f"copy failed: {exc}"
        return rec
    rec.sha256_copy = sha256_file(dst)
    rec.sha256_post, err = try_sha256(read_from)
    if err:
        rec.error = f"post-hash failed: {err}"
    if rec.sha256_post and rec.sha256_pre != rec.sha256_post:
        rec.status = "SOURCE_CHANGED"
    elif rec.sha256_copy != rec.sha256_pre:
        rec.status = "COPY_MISMATCH"
    else:
        rec.status = "VIA_VSS" if read_from != src else "OK"
    make_read_only(dst)
    return rec


def acquire(case: Case, profiles: list[Profile], live_mode: str = "refuse",
            skip_cache: bool = False, check_running: bool = True) -> AcquisitionResult:
    log = case.custody
    if check_running:
        running = {b: pids for b, pids in running_browsers().items() if pids}
        if running:
            log.log("acquire.browsers_running", details={"pids": running, "live_mode": live_mode},
                    level="WARN")
            if live_mode == "refuse":
                raise AcquisitionRefused(
                    f"Browser(s) running: {', '.join(running)}. Close them, or use "
                    "--live-mode shadow (admin) or --live-mode best-effort.")

    for prof in profiles:  # checked up front so nothing is copied if any profile would clash
        if _is_within(case.root, prof.user_data):
            raise AcquisitionRefused("Case folder must not be inside the browser's User Data folder.")
        ev_root = case.evidence_dir / prof.browser / prof.key
        if ev_root.exists() and any(ev_root.iterdir()):
            raise AcquisitionRefused(
                f"{prof.browser}/{prof.key} is already in this case's evidence folder. Evidence is never "
                "overwritten; open a new case to acquire it again.")

    shadow = None
    if live_mode == "shadow":
        from . import vss
        shadow = vss.create(os.path.splitdrive(str(profiles[0].path))[0] + "\\") if profiles else None
        if shadow:
            log.log("vss.create", details={"shadow_id": shadow.shadow_id, "device": shadow.device_object})

    skip_dirs = {"Cache", "Code Cache", "GPUCache"} if skip_cache else set()
    result = AcquisitionResult()
    try:
        for prof in profiles:
            ev_root = case.evidence_dir / prof.browser / prof.key
            log.log("acquire.profile.start", target=str(prof.path),
                    details={"browser": prof.browser, "profile": prof.name,
                             "display_name": prof.display_name, "skip_cache": skip_cache})
            # Local State lives in User Data, one level above the profile.
            extra = [(prof.user_data / "Local State", Path("_UserData") / "Local State")]
            files = [(f, f.relative_to(prof.path)) for f in _iter_files(prof.path, skip_dirs)] + \
                    [(s, r) for s, r in extra if s.exists()]
            prof_counts: dict[str, int] = {}
            for src, rel in files:
                dst = ev_root / rel
                rec = FileRecord(prof.browser, prof.key, str(rel), str(src), str(dst))
                acquire_file(src, dst, rec, shadow)
                result.records.append(rec)
                prof_counts[rec.status] = prof_counts.get(rec.status, 0) + 1
                if rec.status in FLAG_STATUSES:
                    log.log("acquire.file.flag", target=str(src),
                            details={k: getattr(rec, k) for k in
                                     ("status", "sha256_pre", "sha256_copy", "sha256_post", "error")},
                            level="WARN")
            log.log("acquire.profile.done", target=str(prof.path),
                    details={"files": len(files), "status_counts": prof_counts})
            result.profiles.append({"browser": prof.browser, "profile": prof.name, "key": prof.key,
                                    "display_name": prof.display_name, "source": str(prof.path),
                                    "evidence": str(ev_root), "files": len(files),
                                    "status_counts": prof_counts})
    finally:
        if shadow:
            from . import vss
            try:
                vss.delete(shadow)
                log.log("vss.delete", details={"shadow_id": shadow.shadow_id})
            except Exception as exc:  # pragma: no cover
                log.log("vss.delete.failed", details={"error": str(exc)}, level="ERROR")

    write_manifest(case, result)
    make_working_copy(case)
    return result


def write_manifest(case: Case, result: AcquisitionResult) -> None:
    case.manifest_path.parent.mkdir(parents=True, exist_ok=True)
    existing: list[dict] = load_manifest(case) if case.manifest_path.exists() else []
    new_keys = {(r.browser, r.profile) for r in result.records}
    rows = [r for r in existing if (r["browser"], r["profile"]) not in new_keys]
    rows += [asdict(r) for r in result.records]
    with open(case.manifest_path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=MANIFEST_FIELDS)
        w.writeheader()
        w.writerows(rows)
    summary = {"profiles": result.profiles, "status_counts": result.counts()}
    prev = {}
    if case.acquisition_json.exists():
        prev = json.loads(case.acquisition_json.read_text(encoding="utf-8"))
    keep = [p for p in prev.get("profiles", []) if (p["browser"], p["key"]) not in
            {(p2["browser"], p2["key"]) for p2 in result.profiles}]
    summary["profiles"] = keep + result.profiles
    case.acquisition_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    case.custody.log("manifest.write", target=str(case.manifest_path),
                     details={"rows": len(rows), "sha256": sha256_file(case.manifest_path)})


def load_manifest(case: Case) -> list[dict]:
    with open(case.manifest_path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _rmtree_force(path: Path) -> None:
    """Delete working/ (never evidence/). Clears read-only bits first."""
    for dirpath, _dirs, files in os.walk(path):
        for f in files:
            os.chmod(os.path.join(dirpath, f), stat.S_IWRITE | stat.S_IREAD)
    shutil.rmtree(path)


def make_working_copy(case: Case) -> None:
    """evidence/ -> working/. Analysis tools only ever open working/ (SQLite may write -wal/-shm)."""
    if case.working_dir.exists():
        _rmtree_force(case.working_dir)
    n = 0
    for src in _iter_files(case.evidence_dir, set()):
        dst = case.working_dir / src.relative_to(case.evidence_dir)
        _copy_bytes(src, dst)
        os.chmod(dst, stat.S_IWRITE | stat.S_IREAD)
        n += 1
    case.custody.log("working_copy.create", target=str(case.working_dir), details={"files": n})


def verify_evidence(case: Case) -> dict:
    """Re-hash every evidence file against the manifest; also verify the custody chain."""
    from .custody import verify_chain
    rows = load_manifest(case)
    bad, missing, ok = [], [], 0
    for r in rows:
        if not r["sha256_copy"]:
            continue
        p = Path(r["evidence_path"])
        if not p.exists():
            missing.append(r["evidence_path"])
            continue
        h = sha256_file(p)
        if h != r["sha256_copy"]:
            bad.append({"path": r["evidence_path"], "expected": r["sha256_copy"], "actual": h})
        else:
            ok += 1
    chain_ok, problems = verify_chain(case.custody_path)
    result = {"verified": ok, "mismatched": bad, "missing": missing,
              "custody_chain_ok": chain_ok, "custody_problems": problems}
    case.custody.log("verify", details={"verified": ok, "mismatched": len(bad), "missing": len(missing),
                                        "custody_chain_ok": chain_ok},
                     level="INFO" if not bad and not missing and chain_ok else "ERROR")
    return result
