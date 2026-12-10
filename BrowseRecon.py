"""Double-click or run `python BrowseRecon.py`: guided run of the whole BrowseRecon pipeline.

Works from a fresh download without installing the package (uses src/ directly).
- If the repo has a .venv (made by scripts/setup.ps1), the launcher re-runs itself with the
  .venv's Python, so it works whichever `python` was typed.
- Otherwise it checks the required packages (jinja2, psutil, openpyxl) and offers to install
  any that are missing into the Python that is running it.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REQUIRED = {"jinja2": "jinja2>=3.1", "psutil": "psutil>=5.9", "openpyxl": "openpyxl>=3.1"}
_GUARD = "BROWSERECON_LAUNCHED"


def _pause() -> None:
    if len(sys.argv) == 1:
        try:
            input("\nPress Enter to close.")
        except EOFError:
            pass


def _venv_python():
    for rel in (("Scripts", "python.exe"), ("bin", "python")):
        p = ROOT / ".venv" / rel[0] / rel[1]
        if p.is_file():
            return p
    return None


def _relaunch_in_venv() -> None:
    """Run this script again with the repo's .venv Python if we are not already in it."""
    if os.environ.get(_GUARD):
        return
    vpy = _venv_python()
    if vpy is None:
        return
    # sys.prefix is the venv folder when running inside it (python.exe there is a launcher copy).
    if Path(sys.prefix).resolve() == (ROOT / ".venv").resolve():
        return
    env = dict(os.environ, **{_GUARD: "1"})
    try:
        rc = subprocess.call([str(vpy), str(Path(__file__).resolve()), *sys.argv[1:]], env=env)
    except OSError as exc:
        print(f"Could not start {vpy} ({exc}); continuing with {sys.executable}.")
        return
    sys.exit(rc)


def _missing():
    import importlib.util
    return [name for name in REQUIRED if importlib.util.find_spec(name) is None]


def _ensure_packages() -> bool:
    missing = _missing()
    if not missing:
        return True
    print("BrowseRecon needs these Python packages, which are not installed for")
    print(f"  {sys.executable}")
    print("  missing: " + ", ".join(missing))
    cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", *(REQUIRED[m] for m in missing)]
    try:
        answer = input("Install them now? [Y/n] ").strip().lower()
    except EOFError:
        answer = "n"
    if answer in ("", "y", "yes"):
        if subprocess.call(cmd) == 0 and not _missing():
            print("Packages installed.\n")
            return True
        print("\nInstall failed.")
    print("\nTo fix it, run one of these from the BrowseRecon folder, then try again:")
    print("  " + " ".join(f'"{c}"' if (" " in c or ">" in c) else c for c in cmd))
    print("  powershell -ExecutionPolicy Bypass -File scripts\\setup.ps1")
    return False


if __name__ == "__main__":
    _relaunch_in_venv()
    if not _ensure_packages():
        _pause()
        sys.exit(1)
    sys.path.insert(0, str(ROOT / "src"))
    from browserecon.cli import main

    rc = main(sys.argv[1:])
    _pause()
    sys.exit(rc)
