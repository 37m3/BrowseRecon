"""One-command start: `browserecon` with no arguments (or `python BrowseRecon.py`).

Asks a few questions (Enter keeps the default shown in brackets), then runs the whole
pipeline (run-all: acquire, parse, compare, AI chat, keyword search, optional memory and disk,
verify, report, export) and opens the report.
"""
from __future__ import annotations

import getpass
import os
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path


def _ask(prompt: str, default: str = "", inp=input) -> str:
    v = inp(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip().strip('"')
    return v or default


def _yes(prompt: str, default: bool = True, inp=input) -> bool:
    v = inp(f"{prompt} [{'Y/n' if default else 'y/N'}]: ").strip().lower()
    return default if not v else v.startswith("y")


def close_browsers(running: dict[str, list[int]], wait: int = 15) -> None:
    """Ask Chrome / Edge to close normally (so they save their files), then end what is left."""
    if os.name == "nt":
        for exe in ("chrome.exe", "msedge.exe"):
            subprocess.run(["taskkill", "/IM", exe], capture_output=True)
        time.sleep(wait)
        for exe in ("chrome.exe", "msedge.exe"):
            subprocess.run(["taskkill", "/F", "/IM", exe], capture_output=True)
    else:
        import psutil
        for pid in [p for pids in running.values() for p in pids]:
            try:
                psutil.Process(pid).terminate()
            except psutil.Error:
                pass
    time.sleep(2)


def build_argv(answers: dict) -> list[str]:
    argv = ["run-all", "--case-id", answers["case_id"], "--examiner", answers["examiner"],
            "--case-dir", answers["case_dir"], "--browser", answers["browser"],
            "--live-mode", answers["live_mode"]]
    if answers.get("notes"):
        argv += ["--notes", answers["notes"]]
    if answers.get("skip_cache"):
        argv.append("--skip-cache")
    for k in answers.get("keywords") or []:
        argv += ["--keyword", k]
    if answers.get("memory_image"):
        argv += ["--memory-image", answers["memory_image"]]
    if answers.get("disk_image"):
        argv += ["--disk-image", answers["disk_image"]]
    if answers.get("source_root"):
        argv += ["--source-root", answers["source_root"]]
    return argv


def run(inp=input, open_report: bool = True) -> int:
    from .cli import main
    from .discovery import running_browsers
    print("BrowseRecon: Chrome vs Edge browser forensics. Press Enter to keep the value in [brackets].\n")
    now = datetime.now()
    a: dict = {}
    a["case_id"] = _ask("Case ID", f"CASE-{now:%Y%m%d-%H%M}", inp)
    try:
        user = getpass.getuser()
    except Exception:
        user = "Examiner"
    a["examiner"] = _ask("Examiner name", user, inp)
    a["case_dir"] = _ask("Folder for cases", "C:\\cases" if os.name == "nt" else str(Path.cwd() / "cases"), inp)
    a["notes"] = _ask("Notes (optional)", "", inp)
    b = _ask("Browsers: chrome, edge or both", "both", inp).lower()
    a["browser"] = b if b in ("chrome", "edge", "both") else "both"
    a["source_root"] = _ask("Evidence from a mounted image or folder containing Users\\ (Enter = this computer)", "", inp)
    a["live_mode"] = "refuse"
    if not a["source_root"]:
        running = running_browsers()
        names = [n for n, pids in running.items() if pids and (a["browser"] in ("both", n))]
        if names:
            print(f"\n{', '.join(n.capitalize() for n in names)} is running. Its files change while it runs.")
            if _yes("Close it now (it is asked to close normally first)?", True, inp):
                close_browsers(running)
            else:
                a["live_mode"] = "best-effort"
                print("Copying anyway; files that change during the copy are flagged SOURCE_CHANGED.")
    a["skip_cache"] = not _yes("Include the browser cache (slower, bigger)?", False, inp)
    kw = _ask("Keywords to search for, separated by commas (optional)", "", inp)
    a["keywords"] = [k.strip() for k in kw.split(",") if k.strip()]
    a["memory_image"] = _ask("Memory image to analyse with Volatility (optional, Enter to skip, "
                             "'demo' = synthetic demo image)", "", inp)
    a["disk_image"] = _ask("Disk image to analyse with The Sleuth Kit (optional, Enter to skip)", "", inp)
    for k in ("memory_image", "disk_image"):
        if a[k] and not (k == "memory_image" and a[k].lower() == "demo") and not Path(a[k]).exists():
            print(f"  {a[k]} not found: skipped")
            a[k] = ""
    argv = build_argv(a)
    print("\nRunning: browserecon " + " ".join(f'"{x}"' if " " in x else x for x in argv) + "\n")
    rc = main(argv)
    report = Path(a["case_dir"]) / a["case_id"] / "report" / "report.html"
    if report.exists():
        print(f"\nDone. Report: {report}")
        if open_report and os.name == "nt":
            os.startfile(report)          # noqa: S606 - opens the report in the default browser
    return rc


if __name__ == "__main__":
    sys.exit(run())
