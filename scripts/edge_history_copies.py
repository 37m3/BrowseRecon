"""Find the Edge History copies kept in BrowseRecon case folders, list their URLs, and optionally
put one back into the live Edge profile.

  python scripts\\edge_history_copies.py                       list every case's copy
  python scripts\\edge_history_copies.py --case FINAL-001      print that copy's URLs and write a CSV
  python scripts\\edge_history_copies.py --case FINAL-001 --restore
        copy that History back into Edge's Default profile (close Edge first; the current
        History is kept as History.before-restore-<time>). The case evidence is only read.
Standard library only, so plain `python` works.
"""
import argparse
import csv
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

CASES = Path(r"C:\cases")
LIVE = Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft" / "Edge" / "User Data" / "Default"


def webkit(us):
    if not us:
        return ""
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(us))).strftime("%Y-%m-%d %H:%M:%S UTC")


def read_rows(history: Path):
    """Read from a temporary copy so the evidence file is never opened for writing."""
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp) / "History"
        shutil.copyfile(history, t)
        for side in ("-wal", "-journal"):
            s = history.with_name(history.name + side)
            if s.exists():
                shutil.copyfile(s, t.with_name(t.name + side))
        con = sqlite3.connect(t)
        try:
            return con.execute("SELECT url, title, visit_count, typed_count, last_visit_time FROM urls "
                               "ORDER BY last_visit_time").fetchall()
        finally:
            con.close()


def copies(root: Path):
    for case in sorted(p for p in root.iterdir() if p.is_dir()):
        for h in sorted((case / "evidence" / "edge").glob("*/History")):
            yield case.name, h


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", default=str(CASES))
    ap.add_argument("--case")
    ap.add_argument("--profile", default="Default")
    ap.add_argument("--csv")
    ap.add_argument("--restore", action="store_true")
    a = ap.parse_args(argv)
    root = Path(a.cases)

    if not a.case:
        print(f"{'case':<14}{'profile':<10}{'URLs':>6}  {'newest visit':<24}copied at (file time)")
        for name, h in copies(root):
            try:
                rows = read_rows(h)
                newest = webkit(max((r[4] for r in rows), default=0))
                n = len(rows)
            except Exception as exc:  # noqa: BLE001
                n, newest = "?", f"unreadable: {exc}"
            copied = datetime.fromtimestamp(h.stat().st_mtime).strftime("%Y-%m-%d %H:%M local")
            print(f"{name:<14}{h.parent.name:<10}{n:>6}  {newest:<24}{copied}")
        print("\nPick the case with the most URLs that was taken before you deleted the history,")
        print("then run:  python scripts\\edge_history_copies.py --case <case>")
        return 0

    h = root / a.case / "evidence" / "edge" / a.profile / "History"
    if not h.is_file():
        print(f"No Edge History copy at {h}")
        return 1
    rows = read_rows(h)
    for url, title, vc, tc, lv in rows:
        print(f"{webkit(lv)}  visits={vc} typed={tc}  {title or '-'}\n    {url}")
    out = Path(a.csv or f"{a.case}_edge_history.csv")
    with out.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["last_visit_utc", "title", "url", "visit_count", "typed_count"])
        for url, title, vc, tc, lv in rows:
            w.writerow([webkit(lv), title, url, vc, tc])
    print(f"\n{len(rows)} URLs from {h}\nCSV: {out.resolve()}")

    if a.restore:
        try:
            import subprocess
            running = "msedge.exe" in subprocess.run(["tasklist"], capture_output=True, text=True).stdout.lower()
        except Exception:  # noqa: BLE001
            running = False
        if running:
            print("\nEdge is still running. Close every Edge window (and check the tray), then run again.")
            return 1
        dest = LIVE / "History"
        if not LIVE.is_dir():
            print(f"\nEdge profile folder not found: {LIVE}")
            return 1
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        if dest.exists():
            shutil.copy2(dest, dest.with_name(f"History.before-restore-{stamp}"))
        for side in ("-wal", "-journal"):
            s = dest.with_name("History" + side)
            if s.exists():
                s.rename(s.with_name(f"History{side}.before-restore-{stamp}"))
        shutil.copyfile(h, dest)
        os.chmod(dest, 0o666)  # the evidence copy is read-only; Edge needs to write
        for side in ("-wal", "-journal"):
            s = h.with_name("History" + side)
            if s.exists():
                shutil.copyfile(s, dest.with_name("History" + side))
                os.chmod(dest.with_name("History" + side), 0o666)
        print(f"\nRestored {h}\n     -> {dest}\nPrevious History kept as History.before-restore-{stamp}. Open Edge and press Ctrl+H.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
