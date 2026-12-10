"""Extension inventory: which extensions are built into the browser and which were added.

Chromium records every extension it knows about under ``extensions.settings`` in the profile's
``Secure Preferences`` (Windows, not domain-joined) or ``Preferences``. Each entry has a
``location`` code (Chromium ``ManifestLocation``) plus flags such as ``from_webstore`` and
``was_installed_by_default``. Those fields, not the folder list, tell built-in from user-added.
"""
from __future__ import annotations

import json
from pathlib import Path

from .timeutil import iso, webkit_to_datetime

# Chromium extensions::mojom::ManifestLocation
LOCATIONS = {
    0: "invalid",
    1: "internal (store / user install)",
    2: "external_pref",
    3: "external_registry",
    4: "unpacked (developer mode)",
    5: "component (built in)",
    6: "external_pref_download",
    7: "external_policy_download",
    8: "command_line",
    9: "external_policy",
    10: "external_component (built in)",
}

# Order used for sorting and for the summary.
CATEGORIES = ["user-installed", "sideloaded", "external", "policy", "pre-installed",
              "built-in", "folder only", "residual"]

CATEGORY_HELP = {
    "user-installed": "Added by a user (location 1). from_webstore shows if it came from the store.",
    "sideloaded": "Loaded unpacked in developer mode or with --load-extension (location 4 / 8).",
    "external": "Installed by other software via the registry or a preferences file (location 2 / 3 / 6).",
    "policy": "Forced by enterprise policy (location 7 / 9).",
    "pre-installed": "Shipped with the browser or by the OEM as a default app (was_installed_by_default / _oem).",
    "built-in": "Component extension compiled into the browser (location 5 / 10). Not a user action.",
    "folder only": "Folder in Extensions\\ but no entry in Preferences: possibly copied in by hand.",
    "residual": "Entry with no location or manifest: settings left behind (e.g. after removal).",
}

# Categories that point to something someone (a user, software or an admin) added.
ADDED = {"user-installed", "sideloaded", "external", "policy", "folder only"}


def classify(entry: dict) -> str:
    loc = entry.get("location")
    if loc is None and not entry.get("manifest") and not entry.get("path"):
        return "residual"
    if loc in (5, 10):
        return "built-in"
    if entry.get("was_installed_by_default") or entry.get("was_installed_by_oem"):
        return "pre-installed"
    if loc in (7, 9):
        return "policy"
    if loc in (4, 8):
        return "sideloaded"
    if loc in (2, 3, 6):
        return "external"
    if loc == 1:
        return "user-installed"
    return "residual" if loc is None else "external"


def _load_settings(profile_dir: Path) -> dict[str, dict]:
    merged: dict[str, dict] = {}
    for fname in ("Preferences", "Secure Preferences"):
        f = profile_dir / fname
        if not f.is_file():
            continue
        try:
            data = json.loads(f.read_text(encoding="utf-8-sig", errors="replace"))
        except ValueError:
            continue
        settings = ((data.get("extensions") or {}).get("settings") or {})
        for ext_id, entry in settings.items():
            if isinstance(entry, dict):
                cur = merged.setdefault(ext_id, {"_sources": []})
                cur.update(entry)
                cur["_sources"].append(fname)
    return merged


def _resolve_msg(value, root: Path, default_locale: str | None):
    if not (isinstance(value, str) and value.startswith("__MSG_") and value.endswith("__")):
        return value
    key = value[6:-2].lower()
    for loc in filter(None, (default_locale, "en", "en_US")):
        f = root / "_locales" / loc / "messages.json"
        if f.is_file():
            try:
                msgs = {k.lower(): v for k, v in json.loads(
                    f.read_text(encoding="utf-8-sig", errors="replace")).items()}
                if key in msgs:
                    return msgs[key].get("message", value)
            except (ValueError, AttributeError):
                pass
    return value


def _folder_manifest(ext_dir: Path) -> dict:
    versions = sorted(v for v in ext_dir.iterdir() if v.is_dir())
    if not versions:
        return {}
    mf = versions[-1] / "manifest.json"
    if not mf.is_file():
        return {}
    try:
        m = json.loads(mf.read_text(encoding="utf-8-sig", errors="replace"))
    except ValueError:
        return {}
    dl = m.get("default_locale")
    return {"name": _resolve_msg(m.get("name"), versions[-1], dl), "version": m.get("version")}


def _enabled(entry: dict) -> bool | None:
    reasons = entry.get("disable_reasons")
    if isinstance(reasons, list):
        return not reasons
    if isinstance(reasons, int):
        return reasons == 0
    if "state" in entry:
        return entry.get("state") == 1
    return None


def profile_extensions(profile_dir: Path) -> list[dict]:
    """Every extension the profile knows about, with its category. Read-only."""
    settings = _load_settings(profile_dir)
    ext_root = profile_dir / "Extensions"
    folders = {p.name: p for p in ext_root.iterdir()
               if p.is_dir() and p.name != "Temp"} if ext_root.is_dir() else {}
    out = []
    for ext_id in sorted(set(settings) | set(folders)):
        entry = settings.get(ext_id)
        fm = _folder_manifest(folders[ext_id]) if ext_id in folders else {}
        pm = (entry or {}).get("manifest") or {}
        name = fm.get("name")
        if not name or str(name).startswith("__MSG_"):
            name = pm.get("name") or name
        category = classify(entry) if entry is not None else "folder only"
        loc = (entry or {}).get("location")
        t = (entry or {}).get("first_install_time") or (entry or {}).get("install_time")
        try:
            installed = iso(webkit_to_datetime(int(t))) if t else None
        except (TypeError, ValueError):
            installed = None
        out.append({
            "id": ext_id,
            "name": name,
            "version": fm.get("version") or pm.get("version"),
            "category": category,
            "added": category in ADDED,
            "location": loc,
            "location_label": LOCATIONS.get(loc, "unknown" if loc is not None else "-"),
            "from_webstore": (entry or {}).get("from_webstore"),
            "installed_by_default": bool((entry or {}).get("was_installed_by_default")
                                         or (entry or {}).get("was_installed_by_oem")),
            "install_time_utc": installed,
            "enabled": _enabled(entry) if entry else None,
            "on_disk": ext_id in folders,
            "source": "+".join((entry or {}).get("_sources", [])) or "Extensions folder",
        })
    out.sort(key=lambda e: (CATEGORIES.index(e["category"]), (e["name"] or "").lower(), e["id"]))
    return out


def summarize(exts: list[dict]) -> dict[str, int]:
    counts = {c: 0 for c in CATEGORIES}
    for e in exts:
        counts[e["category"]] += 1
    return {c.replace("-", "_").replace(" ", "_"): n for c, n in counts.items() if n}
