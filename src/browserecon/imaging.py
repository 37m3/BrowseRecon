"""Disk / volume imaging: make the image that the Sleuth Kit step analyses.

Built in (no extra download): a raw ("dd") image, read straight from a Windows device
(\\\\.\\PhysicalDriveN, a volume such as C:, or a Volume Shadow Copy of it) or from any file
(e.g. a .vhd/.img), the way dd / dc3dd do it:

* read-only open of the source, sector-aligned chunks;
* SHA-256 and MD5 computed while reading (the "acquisition hash");
* unreadable sectors are written as zeros and listed (dc3dd conv=noerror,sync);
* the finished image is hashed again from disk and must match ("verification hash");
* refuses to write the image onto the volume being imaged, or when there is not enough space;
* a sidecar <image>.json (like FTK Imager's .txt) and chain-of-custody entries.

Imaging a live C: gives an inconsistent picture (files change while it is read), so use --vss to
image a shadow copy of it instead: a frozen, read-only snapshot of the whole volume.

Optional: --format e01 uses ewfacquire (libewf, LGPL, open source) when it is on PATH, for a
compressed Expert Witness (E01) image with the case details embedded. The Sleuth Kit reads both.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from .case import Case
from .hashing import sha256_file
from .timeutil import utc_now_iso

SECTOR = 512
CHUNK = 4 * 1024 * 1024


class ImagingError(Exception):
    pass


# --------------------------------------------------------------------------------- source helpers
def normalise_source(src: str) -> str:
    """'C:' / 'c' -> '\\\\.\\C:'; '1' or 'PhysicalDrive1' -> '\\\\.\\PhysicalDrive1'; files unchanged."""
    s = src.strip()
    if os.name == "nt" or sys.platform == "win32":
        if len(s) in (1, 2, 3) and s[0].isalpha() and (len(s) == 1 or s[1] == ":"):
            return f"\\\\.\\{s[0].upper()}:"
        if s.isdigit():
            return f"\\\\.\\PhysicalDrive{s}"
        if s.lower().startswith("physicaldrive"):
            return "\\\\.\\" + s
    return s


def is_device(path: str) -> bool:
    return path.startswith("\\\\.\\") or path.startswith("\\\\?\\GLOBALROOT")


def device_size(path: str) -> int:
    """Size in bytes of a device (Windows IOCTL_DISK_GET_LENGTH_INFO) or of a regular file."""
    if not is_device(path):
        return os.path.getsize(path)
    import ctypes
    from ctypes import wintypes
    GENERIC_READ, SHARE_RW, OPEN_EXISTING = 0x80000000, 0x3, 3
    IOCTL_DISK_GET_LENGTH_INFO = 0x7405C
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    h = k32.CreateFileW(path, GENERIC_READ, SHARE_RW, None, OPEN_EXISTING, 0, None)
    if h == wintypes.HANDLE(-1).value:
        raise ImagingError(f"Cannot open {path} (run as Administrator?) error {ctypes.get_last_error()}")
    try:
        size = ctypes.c_longlong(0)
        ret = wintypes.DWORD(0)
        ok = k32.DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, None, 0, ctypes.byref(size),
                                 ctypes.sizeof(size), ctypes.byref(ret), None)
        if not ok:
            raise ImagingError(f"Cannot read the size of {path}: error {ctypes.get_last_error()}")
        return size.value
    finally:
        k32.CloseHandle(h)


def list_sources() -> str:
    """Disks and volumes (Windows), for choosing --source."""
    if os.name != "nt":
        return "Listing devices is only supported on Windows; on Linux use lsblk."
    script = ("Get-Disk | Select-Object Number,FriendlyName,@{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}},"
              "PartitionStyle,BusType | Format-Table -AutoSize | Out-String -Width 200; "
              "Get-Volume | Where-Object DriveLetter | Select-Object DriveLetter,FileSystemLabel,FileSystem,"
              "@{n='SizeGB';e={[math]::Round($_.Size/1GB,1)}},@{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,1)}}"
              " | Format-Table -AutoSize | Out-String -Width 200")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    return (r.stdout or r.stderr).strip()


def _same_volume(source: str, out: Path) -> bool:
    """True when the output file would land on the volume being imaged (C: -> C:\\images\\x.raw)."""
    if source.startswith("\\\\.\\") and len(source) == 6 and source.endswith(":"):
        return out.resolve().drive.upper().rstrip("\\") == source[4:6].upper()
    try:
        return not is_device(source) and Path(source).resolve() == out.resolve()
    except OSError:
        return False


# --------------------------------------------------------------------------------- raw imaging
def image_raw(source: str, out: Path, size: int, chunk: int = CHUNK, progress=None) -> dict:
    """Copy `size` bytes from source to out, hashing as it reads. Unreadable sectors -> zeros."""
    sha, md5 = hashlib.sha256(), hashlib.md5()
    bad: list[list[int]] = []          # [first_sector, sector_count]
    done = 0
    with open(source, "rb", buffering=0) as src, open(out, "wb") as dst:
        while done < size:
            n = min(chunk, size - done)
            try:
                src.seek(done)
                data = src.read(n)
                if not data:
                    break
            except OSError:
                data = bytearray()
                for off in range(done, done + n, SECTOR):   # retry this chunk sector by sector
                    try:
                        src.seek(off)
                        data += src.read(SECTOR) or b"\0" * SECTOR
                    except OSError:
                        data += b"\0" * SECTOR
                        s = off // SECTOR
                        if bad and bad[-1][0] + bad[-1][1] == s:
                            bad[-1][1] += 1
                        else:
                            bad.append([s, 1])
                data = bytes(data[:n])
            dst.write(data)
            sha.update(data); md5.update(data)
            done += len(data)
            if progress:
                progress(done, size)
    return {"bytes": done, "sha256": sha.hexdigest(), "md5": md5.hexdigest(), "bad_sectors": bad}


def _ewfacquire() -> str | None:
    return shutil.which("ewfacquire")


def image_e01(case: Case, source: str, out: Path, description: str) -> dict:
    exe = _ewfacquire()
    if not exe:
        raise ImagingError("ewfacquire (libewf) not found on PATH; use --format raw or install libewf")
    target = str(out.with_suffix(""))           # ewfacquire adds .E01 / .E02 ...
    cmd = [exe, "-u", "-t", target, "-f", "encase6", "-c", "fast", "-d", "sha256",
           "-C", case.info.case_id, "-e", case.info.examiner, "-D", description, "-E", "1",
           "-N", "BrowseRecon", source]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise ImagingError(f"ewfacquire failed ({r.returncode}): {(r.stderr or r.stdout)[-800:]}")
    files = sorted(str(p) for p in Path(target).parent.glob(Path(target).name + ".E??"))
    res = {"command": cmd, "output_tail": (r.stdout or "")[-2000:], "files": files,
           "md5": _ewf_hash(r.stdout, "MD5"), "sha256": _ewf_hash(r.stdout, "SHA256")}
    verify = shutil.which("ewfverify")
    if verify and files:                       # re-read the E01 and recompute the hash of the data in it
        v = subprocess.run([verify, "-q", "-d", "sha256", files[0]], capture_output=True, text=True,
                           encoding="utf-8", errors="replace")
        res["verify_sha256"] = _ewf_hash(v.stdout, "SHA256")
        res["verified"] = v.returncode == 0 and res["verify_sha256"] == res["sha256"] is not None
    else:
        res["verified"] = None                 # not checked: ewfverify not found
    return res


def _ewf_hash(text: str | None, algo: str) -> str | None:
    import re
    m = re.search(rf"^{algo} hash calculated over data:\s*([0-9a-f]+)", text or "", re.M)
    return m.group(1) if m else None


# --------------------------------------------------------------------------------- main entry
def acquire_image(case: Case, source: str, out: str | Path, fmt: str = "raw", use_vss: bool = False,
                  description: str = "", progress=None) -> dict:
    log = case.custody
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    src = normalise_source(source)
    shadow = None
    if out.exists():
        raise ImagingError(f"{out} already exists; refusing to overwrite evidence")
    if _same_volume(src, out):
        raise ImagingError(f"The image would be written onto the volume being imaged ({src}); "
                           f"write it to another drive")
    try:
        if use_vss:
            from . import vss
            if not (src.startswith("\\\\.\\") and src.endswith(":")):
                raise ImagingError("--vss needs a volume source such as C:")
            shadow = vss.create(src[4:6] + "\\")
            log.log("image.vss.created", details={"volume": src, "shadow_id": shadow.shadow_id,
                                                 "device": shadow.device_object})
            read_from = shadow.device_object
        else:
            read_from = src
        size = device_size(read_from)
        free = shutil.disk_usage(out.parent).free
        if fmt == "raw" and free < size:
            raise ImagingError(f"Not enough space for a {size:,}-byte image in {out.parent} "
                               f"({free:,} bytes free)")
        started = utc_now_iso()
        log.log("image.start", target=str(out), details={"source": src, "read_from": read_from,
                                                        "size": size, "format": fmt, "vss": use_vss})
        if fmt == "e01":
            res = image_e01(case, read_from, out, description or src)
            summary = {"format": "e01", **res}
        else:
            res = image_raw(read_from, out, size, progress=progress)
            verify = sha256_file(out)
            summary = {"format": "raw", "path": str(out), "source_size": size, **res,
                       "verify_sha256": verify, "verified": verify == res["sha256"] and res["bytes"] == size}
            try:
                os.chmod(out, 0o444)                 # write-protect the image
            except OSError:
                pass
        summary.update({"source": src, "read_from": read_from, "vss": use_vss, "started_utc": started,
                        "finished_utc": utc_now_iso(), "case_id": case.info.case_id,
                        "examiner": case.info.examiner, "description": description})
        sidecar = Path(str(out) + ".json")
        sidecar.write_text(json.dumps(summary, indent=2), encoding="utf-8")
        level = "INFO" if summary.get("verified") is not False and not summary.get("bad_sectors") else "WARN"
        log.log("image.done", target=str(out), details={k: summary.get(k) for k in
                ("format", "bytes", "sha256", "md5", "verify_sha256", "verified", "bad_sectors", "files")},
                level=level)
        (case.out("disk") / "image_acquisition.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        return summary
    finally:
        if shadow is not None:
            from . import vss
            try:
                vss.delete(shadow)
                log.log("image.vss.deleted", details={"shadow_id": shadow.shadow_id})
            except Exception as exc:     # noqa: BLE001
                log.log("image.vss.delete_failed", details={"error": repr(exc)}, level="WARN")
