"""Detect optional dependencies and their versions without failing if absent."""
from __future__ import annotations

import importlib
import importlib.metadata as md
import os
import re
import shutil
import sys
from functools import lru_cache
import subprocess
from dataclasses import dataclass


@dataclass
class Dep:
    name: str
    available: bool
    version: str | None = None
    location: str | None = None
    hint: str = ""


def _pkg_version(*dist_names: str) -> str | None:
    for n in dist_names:
        try:
            return md.version(n)
        except md.PackageNotFoundError:
            continue
    return None


def _module_available(mod: str) -> bool:
    try:
        importlib.import_module(mod)
        return True
    except Exception:
        return False


def _which(*names: str) -> str | None:
    """PATH lookup, then the folder of the running interpreter (a venv's Scripts/ or bin/),
    so tools installed in the venv are found even when the venv is not activated."""
    for n in names:
        hit = shutil.which(n)
        if hit:
            return hit
    here = os.path.dirname(sys.executable)
    for n in names:
        hit = shutil.which(n, path=here)
        if hit:
            return hit
    return None


@lru_cache(maxsize=None)
def _version_from_help(exe: str, pattern: str) -> str | None:
    """For tools installed in another environment: read the version from their --help banner."""
    cmd = [sys.executable, exe] if exe.lower().endswith(".py") else [exe]
    try:
        out = subprocess.run(cmd + ["-h"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    except Exception:
        return None
    m = re.search(pattern, (out.stdout or "") + (out.stderr or ""))
    return m.group(1) if m else None


def detect_hindsight() -> Dep:
    exe = os.environ.get("BROWSERECON_HINDSIGHT") or _which("hindsight", "hindsight.py")
    ver = _pkg_version("pyhindsight") or (exe and _version_from_help(exe, r"Hindsight v(\S+)"))
    avail = bool(exe) or _module_available("pyhindsight")
    return Dep("hindsight", avail, ver, exe, "pip install pyhindsight")


def detect_volatility() -> Dep:
    exe = os.environ.get("BROWSERECON_VOL") or _which("vol", "vol.py")
    ver = _pkg_version("volatility3") or (exe and _version_from_help(exe, r"Volatility 3 Framework (\S+)"))
    avail = bool(exe) or _module_available("volatility3")
    return Dep("volatility3", avail, ver, exe, "pip install volatility3")


def detect_sleuthkit() -> Dep:
    fls = shutil.which("fls")
    ver = None
    if fls:
        try:
            out = subprocess.run([fls, "-V"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
            ver = (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else None
        except Exception:
            ver = None
    return Dep("sleuthkit", bool(fls), ver, fls, "Install The Sleuth Kit and add its bin folder to PATH")


def detect_ewfacquire() -> Dep:
    exe = shutil.which("ewfacquire")
    ver = None
    if exe:
        try:
            out = subprocess.run([exe, "-V"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10)
            ver = (out.stdout or out.stderr).strip().splitlines()[0] if (out.stdout or out.stderr) else None
        except Exception:
            ver = None
    return Dep("ewfacquire", bool(exe), ver, exe,
               "Optional, for 'image --format e01': libewf ewftools (Windows builds: github.com/alpine-sec/ewf-tools)")


def detect_core() -> dict[str, Dep]:
    return {
        "jinja2": Dep("jinja2", _module_available("jinja2"), _pkg_version("jinja2", "Jinja2")),
        "psutil": Dep("psutil", _module_available("psutil"), _pkg_version("psutil")),
    }


def detect_all() -> dict[str, Dep]:
    deps = detect_core()
    deps["hindsight"] = detect_hindsight()
    deps["volatility3"] = detect_volatility()
    deps["sleuthkit"] = detect_sleuthkit()
    deps["ewfacquire"] = detect_ewfacquire()
    return deps
