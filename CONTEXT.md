# BrowseRecon: project context

Hand-over notes for anyone (or any assistant) picking this project up. Read this first, then README.md.

## What this is

- **Course:** SEC-435 Digital Forensics (university project).
- **Topic:** comparative analysis of potential evidence locations in Google Chrome vs Microsoft Edge.
- **Deliverable:** BrowseRecon, a Python 3.10+ command-line tool for Windows (`browserecon`).
- **Repo:** private, `github.com/37m3/BrowseRecon`, branch `main`. Commits are authored by 37m3 only;
  do not add AI co-author or session trailers to commits.

## Requirements (from the assignment brief)

1. **Acquisition:** find Chrome (`%LOCALAPPDATA%\Google\Chrome\User Data`) and Edge
   (`%LOCALAPPDATA%\Microsoft\Edge\User Data`) profiles, copy them into a case folder, never modify
   originals, SHA-256 every file before and after copying, flag mismatches.
2. **Chain of custody:** examiner name, case ID, UTC timestamps, tool and library versions, every
   action, in an append-only log.
3. **Parsing:** run Hindsight (pyhindsight) on each copied profile and save the output.
4. **Comparison:** table of artifact type -> location in Chrome vs Edge, with record counts (history,
   visit counts, downloads, cookies, cache, autofill, bookmarks, sessions, extensions).
5. **Optional:** Volatility 3 on a memory image (browser URLs in RAM); The Sleuth Kit on a disk image
   (deleted files, slack space).
6. **Report:** HTML report with hashes, the comparison table and a timeline.

## Key design decisions

| Decision | Why |
|---|---|
| `evidence/` (read-only, pristine) and `working/` (copy that tools open) | SQLite and Hindsight can create `-wal`/`-shm` files; evidence must stay byte-identical. `browserecon verify` re-hashes evidence at the end. |
| Hash source **pre**, **copy**, source **post** | Distinguishes a bad copy (`COPY_MISMATCH`) from a browser writing during acquisition (`SOURCE_CHANGED`). |
| Default `--live-mode refuse` if chrome.exe / msedge.exe is running | Safest default. `shadow` (admin) reads locked files from a Volume Shadow Copy via PowerShell CIM; `best-effort` flags what it cannot read. |
| Evidence is never overwritten | Re-acquiring the same profile into one case is refused; use a new case. |
| Custody log = JSON Lines with a SHA-256 hash chain (`prev_hash`, `entry_hash`) | Edits, deletions and reordering are detectable. First entry records full environment and dependency versions. |
| Own read-only record counters, separate from Hindsight | Counts work even without Hindsight and cross-check it. |
| Own timeline built from the working copies | Both browsers processed identically; report works without Hindsight. |
| All integrations optional and detected at run time | Missing tool = step skipped, logged, shown as "Not run" in the report. |
| Artifact catalogue in one file (`src/browserecon/artifacts.py`) | Single source of truth for locations, queries and notes. Added beyond the brief: Saved logins (count only), Top sites, Edge Collections (Edge only). |
| Encrypted values (cookies, passwords, cards) are never decrypted | Out of scope and unnecessary for the comparison. |

## Code map

```
src/browserecon/
  cli.py            subcommands: init, acquire, verify, parse, compare, memory, disk, report, run-all, deps
  case.py           case folder + case.json
  custody.py        hash-chained append-only log, verify_chain()
  hashing.py        streaming SHA-256
  discovery.py      User Data + profiles (Local State info_cache), running-browser check (psutil)
  acquisition.py    copy engine, statuses, manifest CSV, working copy, verify_evidence()
  vss.py            Volume Shadow Copy create/delete (Windows, admin)
  artifacts.py      artifact catalogue
  counting.py       SQLite/JSON/dir counters (query_only on working copies)
  compare.py        comparison table -> output/analysis/comparison.{json,csv}
  timeline.py       merged UTC timeline -> output/analysis/timeline.csv
  timeutil.py       WebKit epoch (microseconds since 1601) <-> UTC
  integrations/     deps.py, hindsight.py, volatility.py, sleuthkit.py, urlscan.py
  report/           render.py + templates/report.html.j2 (self-contained HTML)
tests/              35 pytest tests; fixtures/make_profiles.py builds synthetic Chrome + Edge profiles
```

Env overrides for tools installed elsewhere: `BROWSERECON_HINDSIGHT`, `BROWSERECON_VOL`.

## Status (2026-12-09)

**Done and verified on Linux with synthetic data**
- Full pipeline (`browserecon run-all --source-root ...`) end to end; originals unchanged; 35 tests pass.
- Hindsight 2026.11 (real install) runs on both profiles. On the synthetic data it only reports
  bookmarks, because the fixture History DB has a minimal schema; real profiles will parse fully.
- The Sleuth Kit 4.12 (real) recovered a deleted History file from a FAT test image with a matching SHA-256.
- Volatility 3: mocked tests only (no memory image yet). Commands checked against the current
  Volatility 3 source (`windows.pslist.PsList`, `windows.memmap.Memmap --pid N --dump` -> `pid.N.dmp`).

**Not yet tested**
- Live Windows path (`%LOCALAPPDATA%`), `--live-mode shadow` (VSS), Windows long paths, real profiles.

**In progress**
- Windows 11 Pro lab VM ("Windows1" in VirtualBox) is being installed. The owner handles the license
  screen and account/password. Mouse clicks do not reach the guest via computer control; keyboard works.

## Next steps

1. Finish the VM install; install Python 3.12+, Git, Chrome (Edge is built in).
2. `git clone` the repo, `pip install -e .[dev]`, `pip install pyhindsight volatility3`, install TSK and
   add it to PATH, then `browserecon deps`.
3. Generate known test activity in each browser: a few known sites, one Incognito / InPrivate window,
   a download, a bookmark, a form fill, one extension.
4. Run `browserecon run-all` with browsers closed; then again with them open using `--live-mode shadow`
   (as Administrator) and check the `SOURCE_CHANGED` / `VIA_VSS` handling.
5. Capture RAM (WinPmem or DumpIt) while browsers are open, including an InPrivate window, and run
   `browserecon memory`. Image the VM disk (FTK Imager or the VirtualBox disk converted to raw) after
   deleting some history, and run `browserecon disk`.
6. Use the report and comparison table as the basis of the written analysis.

## Conventions

- Timestamps are always UTC ISO-8601 with `Z`.
- Never open anything under `evidence/` or the live `User Data` for writing.
- Add new artifacts in `artifacts.py` and a matching assertion in `tests/test_compare_timeline_report.py`.
- Re-run `pytest` before pushing.
