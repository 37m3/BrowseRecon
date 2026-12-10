"""Double-click or run `python BrowseRecon.py`: guided run of the whole BrowseRecon pipeline.

Works from a fresh download without installing the package (uses src/ directly); the
dependencies from pyproject.toml still need to be installed (scripts/setup.ps1 does that).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from browserecon.cli import main  # noqa: E402

if __name__ == "__main__":
    rc = main(sys.argv[1:])
    if len(sys.argv) == 1:
        input("\nPress Enter to close.")
    sys.exit(rc)
