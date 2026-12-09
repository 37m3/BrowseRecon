"""Locate Chrome and Edge 'User Data' folders and the profiles inside them."""
from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

BROWSERS: dict[str, tuple[str, ...]] = {
    "chrome": ("Google", "Chrome", "User Data"),
    "edge": ("Microsoft", "Edge", "User Data"),
}
PROCESS_NAMES = {"chrome": "chrome.exe", "edge": "msedge.exe"}


@dataclass
class Profile:
    browser: str
    name: str              # folder name, e.g. "Default", "Profile 1"
    display_name: str      # name shown in the browser UI (from Local State)
    path: Path
    user_data: Path
    os_user: str | None = None

    @property
    def key(self) -> str:
        prefix = f"{self.os_user}_" if self.os_user else ""
        return f"{prefix}{self.name}".replace(" ", "_")


def user_data_dir(browser: str, local_appdata: str | Path) -> Path:
    return Path(local_appdata).joinpath(*BROWSERS[browser])


def _looks_like_profile(p: Path) -> bool:
    return p.is_dir() and ((p / "Preferences").exists() or (p / "History").exists())


def list_profiles(browser: str, ud: Path, os_user: str | None = None) -> list[Profile]:
    """Profiles from Local State's profile.info_cache, plus any profile-shaped folder."""
    found: dict[str, Profile] = {}
    local_state = ud / "Local State"
    if local_state.exists():
        try:
            with open(local_state, "rb") as fh:
                data = json.loads(fh.read().decode("utf-8", errors="replace"))
            cache = (data.get("profile") or {}).get("info_cache") or {}
            for folder, meta in cache.items():
                p = ud / folder
                if p.is_dir():
                    found[folder] = Profile(browser, folder, meta.get("name") or folder, p, ud, os_user)
        except (OSError, ValueError):
            pass
    if ud.is_dir():
        for child in sorted(ud.iterdir()):
            if child.name in found:
                continue
            if (child.name == "Default" or child.name.startswith("Profile ")
                    or child.name == "Guest Profile") and _looks_like_profile(child):
                found[child.name] = Profile(browser, child.name, child.name, child, ud, os_user)
    return sorted(found.values(), key=lambda p: (p.name != "Default", p.name))


def discover(browsers: list[str], local_appdata: str | None = None,
             source_root: str | None = None, profile_filter: str | None = None) -> list[Profile]:
    """Live system (LOCALAPPDATA) or an offline/mounted root containing a Users folder."""
    targets: list[tuple[Path, str | None]] = []
    if source_root:
        root = Path(source_root)
        users = root / "Users" if (root / "Users").is_dir() else root
        for u in sorted(users.iterdir()) if users.is_dir() else []:
            la = u / "AppData" / "Local"
            if la.is_dir():
                targets.append((la, u.name))
    else:
        la = local_appdata or os.environ.get("LOCALAPPDATA")
        if not la:
            raise RuntimeError("LOCALAPPDATA is not set. Use --source-root on non-Windows systems.")
        targets.append((Path(la), None))

    profiles: list[Profile] = []
    for la, user in targets:
        for b in browsers:
            ud = user_data_dir(b, la)
            if ud.is_dir():
                profiles.extend(list_profiles(b, ud, user))
    if profile_filter:
        profiles = [p for p in profiles if p.name == profile_filter or p.display_name == profile_filter]
    return profiles


def running_browsers() -> dict[str, list[int]]:
    """PIDs of running chrome.exe / msedge.exe (empty if psutil missing)."""
    out: dict[str, list[int]] = {b: [] for b in BROWSERS}
    try:
        import psutil
    except ImportError:
        return out
    names = {v.lower(): k for k, v in PROCESS_NAMES.items()}
    for proc in psutil.process_iter(["pid", "name"]):
        name = (proc.info.get("name") or "").lower()
        if name in names:
            out[names[name]].append(proc.info["pid"])
    return out
