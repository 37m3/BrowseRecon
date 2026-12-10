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
  cli.py            subcommands: init, acquire, verify, parse, compare, memory, aichat, search, image, disk, report, export, run-all, deps
  case.py           case folder + case.json
  custody.py        hash-chained append-only log, verify_chain()
  hashing.py        streaming SHA-256
  leveldb.py        read-only LevelDB reader (.log + .ldb, pure-Python Snappy)
  aichat.py         AI chatbot activity: History, cookies, Local/Session Storage, IndexedDB,
                    Edge typed text (Web Data autofill_edge_field_values)
  keywords.py       keyword scanner (UTF-8 + UTF-16LE, case-insensitive, context)
  search.py         keyword search over working/ profile copies (raw + decoded LevelDB)
  soundness.py      forensic soundness criteria (ACPO, ISO/IEC 27037/27041, NIST SP 800-86) checked per case
  extensions.py     extension inventory: built in vs added (Secure Preferences extensions.settings)
  discovery.py      User Data + profiles (Local State info_cache), running-browser check (psutil)
  acquisition.py    copy engine, statuses, manifest CSV, working copy, verify_evidence()
  vss.py            Volume Shadow Copy create/delete (Windows, admin)
  deleted_history.py  deleted rows carved from History free space (+ -journal/-wal), last "Clear browsing
                    data" time from Preferences
  demo_memory.py    SYNTHETIC demo memory image (memory --demo): own format, no Volatility, labelled everywhere
  wizard.py         guided run when `browserecon` / `python BrowseRecon.py` is started with no arguments
  imaging.py        disk/volume imager: raw dd-style (hash while reading, zero-fill bad sectors, verify),
                    optional E01 via ewfacquire (libewf); --vss for a live volume
  artifacts.py      artifact catalogue
  counting.py       SQLite/JSON/dir counters (query_only on working copies)
  compare.py        comparison table -> output/analysis/comparison.{json,csv}
  timeline.py       merged UTC timeline -> output/analysis/timeline.csv
  timeutil.py       WebKit epoch (microseconds since 1601) <-> UTC
  integrations/     deps.py, hindsight.py, volatility.py, sleuthkit.py, urlscan.py
  report/           render.py + templates/report.html.j2 (self-contained HTML)
tests/              94 pytest tests; fixtures/make_profiles.py builds synthetic Chrome + Edge profiles
```

Env overrides for tools installed elsewhere: `BROWSERECON_HINDSIGHT`, `BROWSERECON_VOL`.

## Status (2026-12-10)

**Done and verified on Linux with synthetic data**
- Full pipeline (`browserecon run-all --source-root ...`) end to end; originals unchanged; 94 tests pass on Linux (on Windows 2 are skipped: the Linux-only real-TSK test and one other platform-specific test).
- Hindsight 2026.11 (real install) runs on both profiles. On the synthetic data it only reports
  bookmarks, because the fixture History DB has a minimal schema; real profiles will parse fully.
- The Sleuth Kit 4.12 (real) recovered a deleted History file from a FAT test image with a matching SHA-256.
- Volatility 3: mocked tests only (no memory image yet). Commands checked against the current
  Volatility 3 source (`windows.pslist.PsList`, `windows.memmap.Memmap --pid N --dump` -> `pid.N.dmp`).
  Since AI-001 (2026-12-10): pslist + psscan merged, exited processes skipped, default dump plugin
  `windows.vadinfo.VadInfo --pid N --dump` -> `pid.N.vad.<start>-<end>.dmp` (user-mode regions only).

**Verified on the Windows 11 Pro lab VM ("Windows1", VirtualBox) on 2026-12-09/10**
- Python 3.12.10, Chrome 158, Edge; Hindsight 20261100, Volatility 3 2.28.2, Sleuth Kit 4.15.0, WinPmem 4.0 rc2.
- `pytest` at that time: 34 passed, 1 skipped (the Linux-only real-TSK test). The suite has since grown to 94.
- LAB-001 (browsers closed): 1,093 files, all OK, verify OK, Hindsight OK for both profiles.
- LAB-002 (browsers running, default mode): refused, exit code 3.
- LAB-003 (`--live-mode shadow`): 1,124 files, 66 `VIA_VSS`, 0 mismatches; shadow copy created and deleted.
  A Chrome visit made seconds before was not yet on disk (held in memory).
- Memory (14.4 GB WinPmem image): 18/18 browser processes scanned; 7,363 (Chrome) and 8,920 (Edge)
  unique URLs; pages opened only in Incognito / InPrivate were found in RAM.
- Disk (1 GB NTFS test VHD): deleted Edge `History` and `Top Sites` found and recovered. The deleted Chrome
  files were not found because NTFS reused their MFT entries (46, 48) for new directories (`istat` shows
  "Microsoft"/"Edge", sequence 1/2). Not a tool bug; a real limit of deleted-file recovery.
- FINAL-001 (browsers closed, after a bookmark, a form fill and one extension in each browser):
  2,120 files all OK, verify OK, custody chain OK, 85 timeline events. Bookmarks 1/1, autofill 3/3.
- Fixed after the VM run: URL scanner glued neighbouring strings across apostrophes and could drop a
  balanced closing parenthesis.
- Fixed after FINAL-001: the cache count counted files. Windows Chromium uses the block-file cache, where
  small entries live inside data_1..3, so FINAL-001 showed 43/77 while the real entry counts (index header
  `num_entries`, same as Hindsight) are 91/445. Now reads the index header; simple cache counts `<hash>_0` files.
- Added `extensions.py`: classifies every extension from `Secure Preferences`/`Preferences`
  (`extensions.settings`: location code, from_webstore, was_installed_by_default) as user-installed,
  sideloaded, external, policy, pre-installed, built-in, folder only or residual. Extension installs are now
  timeline events (`extension_installed`). The Extensions count is now registered extensions minus leftover
  entries, which matches Hindsight's "extension (installed)" count (FINAL-001: Chrome 7, Edge 13).

- Forensic soundness section (report section 2, output/analysis/soundness.json): 10 criteria with the standard
  each comes from and a pass/warn/fail result computed from the case records, plus a per-artifact
  cross-check against Hindsight.
- Slack test (C:\evidence\slack.vhd, 64 MB NTFS, 4 KB clusters): 40 files written with URLs then truncated,
  40 large URL files deleted and 200 small files written. `blkls -s` returned ~1 MB of slack, all zeros;
  `blkls` (unallocated) still held every deleted URL. Windows 11 zero-fills the tail of the last cluster, so
  the disk module now also scans unallocated clusters and reports bytes / non-zero bytes / return code.

- SLACK-001 (`browserecon disk` on slack.vhd): slack 999,424 bytes, all zero; unallocated 56.5 MB with
  72,460 unique URLs (every planted URL that was not in an allocated cluster).
- OLD-001 (Chromium 90.0.4430.0, official snapshot Win_x64/857947, MD5 checked, profile under
  C:\oldtest via --source-root): pre-96 layout picked up (Cookies in the profile root, no Extensions
  folder; extensions read from Secure Preferences). 110 files OK, verify OK, soundness 8 pass / 2 design,
  all 7 Hindsight cross-checks match. Cookies = 0 is correct (the test sites set no cookies).
- FINAL-001 refreshed: soundness 8 pass / 2 design, all Hindsight cross-checks match.
- DEMO-002 (2026-12-10, after the review fixes): 3,028 files OK, Hindsight OK on both profiles with
  no console-encoding error, new "Search terms" row (Chrome 0, Edge 1), soundness 8 pass / 2 design,
  verify OK.
- AI-001 Edge memory pass (2026-12-10 17:35-18:06 UTC, `--browser edge`, merged with the earlier Chrome pass
  of the same image): 29 processes dumped in total (10 Chrome kept from the earlier pass), Edge 2,965 unique
  URLs in RAM (Chrome 975), "test prompt bravo" 6 hits and "five browser artifacts" 8 hits in Edge memory.
  Report and export rebuilt; soundness 8 pass / 2 design.

- `scripts/setup.ps1` tested in the VM: ready install -> READY (exit 0); fresh clone with -CheckOnly -> NOT READY
  (exit 1); fresh clone with -Yes -RunTests -> created .venv, installed core + pyhindsight + volatility3,
  downloaded TSK 4.15.0, tests 44 passed / 1 skipped (suite size at the time), READY. Hindsight/Volatility are now also found in the
  venv when it is not activated.

- IMG-001 disk imaging test (2026-12-10, VM): slack.vhd mounted read-only as disk 1, `browserecon image --source 1
  --out C:\evidence\img\slack_disk1.raw --analyse`: 67,108,864 bytes, SHA-256 d6ffcd7c...3d39a6c (matches
  Get-FileHash), re-hash verified, no bad sectors; the disk step on the new image gave the same result as
  SLACK-001 (slack all zero, 72,460 URLs in unallocated).
- E01 compatibility: the VM's Sleuth Kit 4.15.0 lists "ewf" in `mmls -i list`; `browserecon disk` on
  tests/fixtures/e01/fat_deleted_history.E01 found 1 deleted Chrome History and recovered it with the expected
  SHA-256 b96fd8c4...58e2d2; tests/test_e01_fixture.py passes on Windows. `image --format e01` (ewfacquire +
  ewfverify) tested on Linux (libewf 20140814); ewfacquire is not installed in the VM.

- Deleted history (2026-12-10, VM): `compare` on AI-001, DEMO-002, FINAL-001 found 0 deleted History rows and no
  "Clear browsing data" time in any profile (nothing was cleared in these runs). AI-001 History free space: Chrome
  196,858 unused bytes with 53 non-zero, Edge 234,021 with 51: Chromium zeroes freed space (consistent with SQLite
  secure_delete), so row carving mainly helps with History files written by other tools / older builds; removed
  entries are better sought in unallocated disk space and memory. Carver verified on synthetic SQLite (all 33
  surviving deleted rows recovered with title/time, no false hits).

- DEL-001 deletion test (2026-12-10 ~19:10 UTC, VM): opened https://example.com/?brtest-<browser>-keep and
  ?brtest-<browser>-del in Edge and Chrome, deleted the "-del" entry from each browser's history page (single-entry
  delete), closed both, `run-all --skip-cache` with the four markers as keywords. Result, identical for both browsers:
  deleted page in live History 0, in History free space 0 (wiped), still found 16 times in other profile files:
  Sessions\Session_* (6 + 3), Sessions\Tabs_* (3), Shortcuts (4). Kept page: live History 1, 9 other hits.
  No "Clear browsing data" time recorded (single-entry delete does not set it). No disk image or memory capture
  (time limit).

- Outside review fixes (2026-12-10): soundness S1/S2/S3 no longer pass with 0 files checked ("Insufficient
  evidence: 0 files checked", regression test for an all-LOCKED_SKIPPED manifest); comparison rows carry
  chrome/edge_coverage ("1 of 2 profiles counted"), *_partial and partial; the Edge-Chrome difference is withheld
  with a note when either total is partial; sample_export/ added so the sample report's export links work.

**Not yet tested**
- Windows long paths (> 260 chars), E01 images, multiple OS users, Edge Legacy / very old Edge builds.

## Next steps

1. In the VM: `cd C:\BrowseRecon; git pull`, then `browserecon compare` and `browserecon report` on FINAL-001
   to refresh the cache counts (no re-acquisition needed).
2. Optional: re-run `browserecon memory` on a new case to get clean URL lists (takes ~40 min for 18 processes).
3. Use the FINAL-001, LAB-001 / LAB-003 reports and the findings above for the written analysis.

## Conventions

- Timestamps are always UTC ISO-8601 with `Z`.
- Never open anything under `evidence/` or the live `User Data` for writing.
- Add new artifacts in `artifacts.py` and a matching assertion in `tests/test_compare_timeline_report.py`.
- Re-run `pytest` before pushing.

**AI-001: ChatGPT prompt test (2026-12-10, logged-out ChatGPT, Win 11 VM)**
Prompts: Chrome "BrowseRecon test prompt alpha: explain how NTFS stores deleted files in three
sentences" (02:03 UTC); Edge "BrowseRecon test prompt bravo: list five browser artifacts useful in
digital forensics" (02:04 UTC). RAM captured with WinPmem while both were open (C:\evidence\mem_ai.raw).

| Source | Chrome | Edge |
|---|---|---|
| History | visit + conversation ID 6b1a0874-… (/uc/ path) | visit + conversation ID 6b1a08ac-… |
| Page title | generic "ChatGPT: Chat, Work, Create & Code with AI" (no per-chat title when logged out) | same |
| Cookies | 7 chatgpt.com cookies (names only) | 7 |
| Local Storage | noAuthUserMessageCount = 1; composerDraft/v1 key deleted (draft cleared on send) | same |
| Session Storage | no prompt | no prompt |
| IndexedDB | no chatgpt.com database | none |
| Web Data (typed text) | nothing (Chrome keeps no such table) | FULL PROMPT + time 02:04:35 UTC, field "Chat with ChatGPT" (autofill_edge_field_values) |
| Keyword search of profile files | no hits | hits only in Web Data |
| RAM | FULL PROMPT: browser process 9928 and two renderers (9260, 10712) as JSON `"prompt":"…"` with conversation/send IDs | FULL PROMPT: renderer 10732 (JSON `"prompt"`) and browser process 11588 |

Lessons from the RAM runs (all fixed in the tool):
- pslist was cut short on this live capture (list stops ~01:38 UTC) and missed all running Chrome
  processes -> merge with psscan (44 vs 27 browser processes found).
- memmap dumps include kernel pages shared by all processes (clipboard text appeared in every dump)
  -> default to vadinfo (user-mode regions only).
- vadinfo crashed with UnicodeEncodeError on Edge's main process -> force UTF-8, scan partial dumps.
- vadinfo/memmap --pid cannot reach psscan-only processes -> bundled plugin
  browserecon_vads.ScanVadDump (pool scan + vadinfo's dump routine).
- --browser / --pid select processes; a Chrome-only pass took ~26 min, a full pass ~35-60 min.
