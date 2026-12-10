# BrowseRecon: Chrome vs Edge browser forensics

SEC-435 Digital Forensics project: a comparative analysis of potential evidence locations in
Google Chrome and Microsoft Edge on Windows.

`BrowseRecon` acquires browser profiles in a forensically sound way, records a tamper-evident chain of
custody, runs Hindsight on the copies, compares where each artifact lives in Chrome and Edge
(with record counts), optionally analyses a memory image (Volatility 3) and a disk image
(The Sleuth Kit), and writes a self-contained HTML report.

## Install (Windows, Python 3.10+)

### One step: setup script

From the BrowseRecon folder:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1 -CheckOnly   # report only, installs nothing
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1              # check, then install what is missing
```

It checks, and installs only when missing: Python 3.10+ (winget, per-user), the `.venv`, the core
packages (browserecon, jinja2, psutil, pytest), the optional pyhindsight and volatility3, and The Sleuth
Kit (official Windows build from the sleuthkit GitHub releases, SHA-256 checked when GitHub publishes a
digest, unpacked to `C:\tools\tsk` and added to the user PATH). It ends with `browserecon deps` and
prints READY or NOT READY (exit code 0 / 1).

| Option | Effect |
|---|---|
| `-CheckOnly` | Only check and report |
| `-CoreOnly` | Skip Hindsight, Volatility 3 and The Sleuth Kit |
| `-Yes` | Install without asking (passes winget's agreement flags) |
| `-TskDir <path>` | Where to unpack The Sleuth Kit |
| `-RunTests` | Also run the test suite |

### Manual install

```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -e .            # core: jinja2, psutil
pip install pyhindsight     # optional: Hindsight parsing
pip install volatility3     # optional: memory analysis
# optional: The Sleuth Kit for Windows, with its bin\ folder on PATH
browserecon deps                    # shows what is installed, with versions
```

If Hindsight or Volatility are installed in a different environment, point browserecon at them with
`BROWSERECON_HINDSIGHT=<path to hindsight(.exe|.py)>` or `BROWSERECON_VOL=<path to vol(.exe|.py)>`.

## Quick start

One command, no options to remember:

```powershell
browserecon            # or: python BrowseRecon.py   (from the downloaded folder)
```

It asks for the case ID, examiner, case folder, which browsers, keywords and any memory or disk
image (Enter keeps the default for each), offers to close Chrome / Edge if they are running,
then runs every step (acquire, Hindsight, compare, deleted history, AI chat, keyword search,
memory, disk, verify, report, export) and opens the report.

The same run without questions:

```powershell
# Close Chrome and Edge first (or see "Running browsers" below)
browserecon run-all --case-id C001 --examiner "Your Name" --case-dir D:\cases
start D:\cases\C001\report\report.html
```

The report opens on a **Findings (plain English)** tab written for any reader: whether the
evidence can be trusted, AI chatbot use (including recovered prompts), what was searched for,
websites visited, downloads, add-ons someone installed, keyword hits, and memory / disk results.
Each finding has a *details* link to the **Full technical report** tab, which holds the numbered
sections with file locations, hashes and the chain of custody. Printing shows both.

The report's header has **Export** buttons: *Excel workbook* and *CSV files (ZIP)* (links to the
case's `export` folder), *Print / Save as PDF*, and *Findings as text*. Every table in the
technical tab also has a **⬇ CSV** button (the timeline exports the rows its filters show).

To get the data itself, `browserecon export --case D:\cases\C001` (also run by `report` and
`run-all`; `report --no-export` skips it) writes to `<case>\export\`:

* `C001_export.xlsx`: one Excel workbook. A *Contents* tab links to one tab per topic: Summary
  (plain-English findings), Comparison, Timeline, Searches, Visits, Downloads, Cookies, Bookmarks,
  Extensions, AI conversations, AI typed prompts, AI site storage, Keyword hits, Memory keyword
  hits / URLs / processes, Deleted files, Soundness, Evidence files, Chain of custody. Headings
  are frozen, every tab has filters, and Chrome / Edge rows are tinted.
* `C001_export.zip`: the same tables as UTF-8 CSV in numbered folders (`01_summary`,
  `02_browsing`, `03_ai_chat`, `04_keywords`, `05_memory`, `06_disk`, `07_integrity`), with a
  README and `SHA256SUMS.txt`.

Tabs for steps that were not run (memory, disk) are left out. Both files are hashed in the chain of custody. `--format xlsx`
or `--format zip` writes only one.

Step by step:

```powershell
browserecon init    --case-id C001 --examiner "Your Name" --case-dir D:\cases --notes "Lab VM 1"
browserecon acquire --case D:\cases\C001 [--browser chrome|edge|both] [--profile "Profile 1"] [--skip-cache]
browserecon parse   --case D:\cases\C001                       # Hindsight on every profile
browserecon compare --case D:\cases\C001                       # comparison table + timeline
browserecon memory  --case D:\cases\C001 --image mem.raw       # optional, Volatility 3
browserecon image   --case D:\cases\C001 --source 1 --out E:\img\disk1.raw  # optional, make a disk image
browserecon disk    --case D:\cases\C001 --image disk.dd       # optional, The Sleuth Kit
browserecon verify  --case D:\cases\C001                       # re-hash evidence + check custody chain
browserecon report  --case D:\cases\C001
```

Every subcommand accepts `--examiner` to record who performed that step (custody transfer).
`--source-root` acquires from an offline folder that contains `Users\` (for example a mounted
image) instead of the live `%LOCALAPPDATA%`.

### Try it without Windows or real data

```bash
python tests/fixtures/make_profiles.py demo_src        # synthetic Chrome + Edge profiles
browserecon run-all --case-id DEMO --examiner "Demo" --case-dir cases --source-root demo_src
```

## Case folder

```
C001/
  case.json                        examiner, case ID, created (UTC), tool version
  custody/chain_of_custody.jsonl   append-only, hash-chained log
  evidence/<browser>/<profile>/    pristine copies, read-only, never opened by tools
  working/<browser>/<profile>/     duplicate that analysis tools open
  manifests/acquisition_manifest.csv   per-file SHA-256 pre/copy/post, MAC times, status
  output/hindsight/  output/analysis/  output/memory/  output/disk/
  report/report.html
```

## How the originals are protected

* Sources are only ever opened with `open(path, "rb")`. Nothing is written under `User Data`,
  and the tool refuses to run if the case folder is inside it.
* Every file is hashed **before** copying, the **copy** is hashed, and the source is hashed again
  **after** copying. Status per file:

  | Status | Meaning |
  |---|---|
  | `OK` | pre = copy = post |
  | `SOURCE_CHANGED` | pre ≠ post: the browser wrote to the file during acquisition |
  | `COPY_MISMATCH` | source unchanged but the copy differs: copy is not trustworthy |
  | `LOCKED_SKIPPED` | file could not be read (locked by a running browser) |
  | `VIA_VSS` | read from a Volume Shadow Copy because the live file was locked |

* SQLite `-wal` / `-journal` files are copied with their databases, so uncommitted records survive.
* Evidence copies are set read-only. A second copy in `working/` is what SQLite, Hindsight and
  the counters open, because SQLite may create `-shm`/`-wal` files when a database is opened.
  `browserecon verify` re-hashes `evidence/` at the end to show it never changed.
* Evidence is never overwritten: acquiring the same profile twice into one case is refused.

### Running browsers

`--live-mode refuse` (default) stops if `chrome.exe` or `msedge.exe` is running.
`--live-mode shadow` (run as Administrator) creates a Volume Shadow Copy, copies locked files
from the snapshot and deletes the snapshot afterwards; both steps are logged.
`--live-mode best-effort` copies what it can and flags the rest.

## Chain of custody log

One JSON object per line. Each entry holds the SHA-256 of the previous entry, so editing,
deleting or reordering any line is detected by `browserecon verify`. The first entry records the
environment (host, OS, OS user, Python, browserecon and every dependency version).

```json
{"seq": 12, "utc": "2026-12-09T18:02:11.123Z", "case_id": "C001", "examiner": "Name",
 "level": "WARN", "action": "acquire.file.flag", "target": "C:\\...\\History",
 "details": {"status": "SOURCE_CHANGED", "sha256_pre": "...", "sha256_copy": "...", "sha256_post": "..."},
 "prev_hash": "<entry_hash of seq 11>", "entry_hash": "<sha256 of this entry>"}
```

Note: a hash chain makes tampering *detectable*, not impossible. For coursework, record the final
`entry_hash` in your notes or report so the whole log can be checked against it later.

## AI chatbot activity and keyword search

```powershell
browserecon aichat --case D:\cases\C001                                  # also part of run-all
browserecon search --case D:\cases\C001 --keyword "words from a prompt"  # profile copies
browserecon memory --case D:\cases\C001 --image mem.raw --keyword "words from a prompt"
```

* `aichat` lists, per profile, ChatGPT / Gemini / Claude / Copilot / Perplexity / DeepSeek visits,
  conversation IDs and titles (History), session cookie names, and what those sites stored in
  Local Storage, Session Storage and IndexedDB. LevelDB folders are read with a built-in, read-only
  reader that also decompresses Snappy blocks and shows overwritten or deleted values still on disk.
* Edge only: Edge saves text typed into fields on web pages in `Web Data`
  (`autofill_edge_field_values` joined to `autofill_edge_field_client_info` for the site and the
  field label). `aichat` reports those entries for AI sites as typed prompts, with the time first
  entered. In testing, the full ChatGPT prompt was there ("Chat with ChatGPT" field on chatgpt.com).
  Chrome keeps no such record.
* `search` scans every file in the profile copies (and decoded LevelDB records) for each keyword,
  as UTF-8 and UTF-16LE, case-insensitive, with context. `--keywords-file` takes one keyword per line.
* `memory --keyword` runs the same search inside each Chrome/Edge process dump. A prompt typed into a
  web chatbot is sent to the provider's servers; while the tab is open it is usually still in RAM.
* Output: `output/analysis/ai_chat.json`, `ai_conversations.csv`, `ai_typed_text.csv`, `keyword_hits.csv`,
  `output/memory/memory_keyword_hits.csv`; report sections 7 and 8. `run-all` accepts `--keyword` too.

## Deleted and cleared history

`browserecon compare` (and `run-all`) also looks for history that was removed:

* **When "Clear browsing data" was last used.** Chrome and Edge write the time to
  `browser.last_clear_browsing_data_time` in the profile's `Preferences`, together with the boxes
  that are ticked in that dialog and the time range. The report shows it, and it is a
  `history_cleared` event in the timeline.
* **Deleted rows of the History database.** SQLite leaves a deleted row's bytes in place until the
  space is reused. BrowseRecon reads the evidence copy of `History` (plus `History-journal` /
  `History-wal` if they were acquired) byte by byte, without opening it in SQLite, and looks only
  in space that holds no live rows: free pages, the unused gap in each page, and deleted cells.
  Every web address found there that is **not** in the live `urls` table is listed as deleted.
  Where the row layout survived, the page title, visit count, typed count and last visit time are
  recovered too, and the entry is added to the timeline as `deleted_visit` (time = last visit).
  Addresses still in the live table (older copies of rows that changed) are only counted.

When keywords were searched for (`search`, `memory --keyword`, `disk --keyword`), section 7 also
has a table "Where each searched-for item can still be found": for each keyword, per browser, the
number of matches in live History, History free space, other profile files and memory, and on the
disk image in unallocated space, slack and rebuilt History rows. With marker text in test pages
that are then deleted, this compares how much deleted evidence each browser leaves behind.

Results: report section 7, a "Deleted or cleared history" card in the Findings tab,
`output/analysis/deleted_history.{json,csv}`, and the export. Finding nothing does not prove
nothing was deleted: SQLite may already have reused the space, and on the lab VM the free space in
Chrome's and Edge's History files was zero-filled (Chromium wipes deleted rows), in which case the
Findings card says so and removed entries can only turn up in unallocated disk space or memory. Deleted whole files (a deleted
History file) need a disk image: see `browserecon disk`.

## Forensic soundness

Section 2 of the report (and `output/analysis/soundness.json`) lists the criteria the tool is built
to meet, the standard each comes from (ACPO Good Practice Guide 2012, ISO/IEC 27037:2012,
ISO/IEC 27041:2015, NIST SP 800-86) and a pass / warn / fail result computed from the case's own
manifest, verify run, custody log and a per-artifact count cross-check against Hindsight.

## Comparison table

Defined in `src/browserecon/artifacts.py` (single source of truth). Counts come from BrowseRecon's own read-only
queries, so they cross-check Hindsight rather than depend on it.

| Artifact | Location (relative to profile) | Counted as |
|---|---|---|
| History (URLs) | `History` | rows in `urls` |
| Visits | `History` | rows in `visits`, plus `SUM(urls.visit_count)` |
| Search terms | `History` | rows in `keyword_search_terms` (what was typed into the search engine) |
| Downloads | `History` | rows in `downloads` |
| Cookies | `Network\Cookies` (older: `Cookies`) | rows in `cookies` |
| Cache | `Cache\Cache_Data` | cache entries (block-file index header, or `<hash>_0` files) |
| Autofill | `Web Data` | rows in `autofill` |
| Bookmarks | `Bookmarks` (JSON) | URL nodes |
| Sessions | `Sessions\Session_*`, `Tabs_*` | files |
| Extensions | `Secure Preferences` + `Extensions\<id>` | registered extensions, split into built-in / pre-installed / user-installed / sideloaded / external / policy |
| Saved logins | `Login Data` | rows in `logins` (never decrypted) |
| Top sites | `Top Sites` | rows in `top_sites` |
| Collections (Edge only) | `Collections\collectionsSQLite` | rows in `items` |

Outputs: `output/analysis/comparison.csv`, `comparison.json`, `timeline.csv`.

In the timeline, each visit says how the page was reached, in words, decoded from
`visits.transition`: for example `TYPED (typed in the address bar)`, `LINK (clicked a link)`,
`FORM_SUBMIT (submitted a form)`, `RELOAD`, plus qualifiers such as `FORWARD_BACK` and
`FROM_ADDRESS_BAR`. Each search term is a `search` event, dated by the first visit to its
results page.

## Optional modules

All are detected at run time. If one is missing the step is skipped, logged, and shown as
"Not run" in the report.

* **Hindsight**: `hindsight -i <working profile> -o <out> -f sqlite -b Chrome|Edge -t UTC`.
  Output and a summary of record types per profile are hashed and logged.
* **Volatility 3**: `windows.pslist` and `windows.psscan` find chrome.exe / msedge.exe processes
  (merged; a capture from a running system can cut pslist short, and in testing it missed the open
  Chrome entirely). Processes that had already exited are listed but not dumped.
  `windows.vadinfo --dump` writes each live process's own memory regions, and they are scanned for
  URLs (ASCII and UTF-16) and keywords. `--dump-method memmap` uses `windows.memmap` instead, which
  also takes in kernel pages shared by every process (the same text, such as the clipboard, then
  appears in every dump). Dumps are deleted after scanning unless `--keep-dumps` (single-file
  dumps are hashed in the chain of custody). URLs from Incognito / InPrivate windows only exist in RAM, so
  this is where they show up. The first run downloads Windows symbol tables and can be slow.
  A full pass takes 35-60 minutes, so it can be split: `--browser chrome` now and
  `--browser edge` later (or `--pid N`). A later pass of the **same image** keeps the earlier
  pass's results for the processes it skips, so both browsers end up in one summary
  (`--no-merge` turns this off; the merge is logged as `memory.merge`).
* **Synthetic memory demo** (`browserecon memory --case <case> --demo`, or `--memory-image demo`
  in `run-all`, or `demo` in the guided run): for showing the memory step without waiting
  35-60 minutes. It writes `<case>\demo\SYNTHETIC_DEMO_memory.img`, a small file in BrowseRecon's
  own made-up format (**not a Windows memory image and not a capture of any computer**) holding a
  process table and a block of bytes per Chrome / Edge process with demo URLs, demo chatbot prompts
  and "Incognito-only" demo pages. Volatility is not run on it: the table stands in for
  pslist/psscan and the blocks for the dumps; the URL / keyword scanning, CSVs, report and export
  are the real code. Everything is labelled: `"synthetic": true` in memory_summary.json, a
  `memory.synthetic` WARN entry in the chain of custody, a red "SYNTHETIC DEMO DATA" banner in report
  section 11, "SYNTHETIC DEMO" on the Findings cards and in the export's memory tab descriptions.
  Do not use it in a real case.
* **The Sleuth Kit**: `mmls` finds NTFS partitions, `fls -r -d -p` lists deleted entries under the
  Chrome/Edge User Data paths, `icat` recovers them (hashed and logged), `blkls -s` streams
  file slack and `blkls` streams unallocated clusters through a URL / SQLite-header scan. On Windows 11
  NTFS the slack was zero-filled in testing, so remnants of deleted data turn up in unallocated space. Entries whose MFT record was reallocated are
  listed but not recovered (their content belongs to another file) unless `--recover-realloc`.
  Slack-space results are fragments and should be treated as leads. Unallocated space is also
  searched for browser-history rows whose SQLite record layout survived (url, title, visit count,
  typed count, last visit time); they are listed in report section 12 and
  `output/disk/unallocated_history_rows_o<offset>.csv`. `--keyword` searches slack and unallocated
  space for the examiner's keywords too. E01 images need a TSK build
  with libewf; otherwise convert to raw first.

### Disk imaging (`browserecon image`)

BrowseRecon can make the disk image that the Sleuth Kit step reads. Run it from an Administrator
prompt:

```powershell
browserecon image --list                                             # disks and volumes
browserecon image --case D:\cases\C001 --source 1 --out E:\img\disk1.raw --analyse
browserecon image --case D:\cases\C001 --source C: --vss --out E:\img\c.raw  # live system drive
browserecon image --case D:\cases\C001 --source 1 --out E:\img\disk1 --format e01
```

`--source` is a disk number (`1` = `\\.\PhysicalDrive1`), a volume (`E:`), or a file such as a
mounted-elsewhere `.vhd`. The built-in imager writes a raw (dd) image the way dd / dc3dd do: the
source is opened read-only, SHA-256 and MD5 are computed while reading, unreadable sectors are
written as zeros and listed, and the finished image is hashed again and must match. It refuses to
overwrite a file, to write onto the volume being imaged, or to start without enough free space.
The image is set read-only and gets a `<image>.json` sidecar; the details go into the chain of
custody (`image.start`, `image.done`), `output/disk/image_acquisition.json`, report section 12 and
the export. `--vss` images a Volume Shadow Copy of a live volume (a frozen snapshot) and deletes the
copy afterwards. `--analyse` runs the `disk` step on the new image.

`--format e01` hands the job to `ewfacquire` from the open-source libewf project (LGPL) if it is on
PATH, for a compressed EnCase (E01) image with the case number and examiner stored inside. Windows
builds: [alpine-sec/ewf-tools](https://github.com/alpine-sec/ewf-tools). The hashes ewfacquire reports are
recorded, and `ewfverify` (if present) re-reads the E01 to check them. The Sleuth Kit reads E01
only if it was built with libewf (`mmls -i list` shows `ewf`; the official Windows 4.15.0 build
does, tested with `tests/fixtures/e01/`); the raw format always works. `browserecon deps` shows whether
ewfacquire was found.

Capturing RAM on a lab VM: WinPmem or DumpIt. FTK Imager also works for disks if preferred.

## Tests

`sample_report.html` (with its Excel / ZIP export in `sample_export/`, which the report's export
buttons link to) is a full report built from the synthetic test profiles and the SYNTHETIC demo
memory image (`--memory-image demo`)
(`python tests/fixtures/make_profiles.py <dir>`, then `run-all --source-root <dir>`). It holds no
real data. Hindsight cannot parse the minimal synthetic History schema, so soundness check S8 shows
WARN there; on real profiles (lab VM cases FINAL-001, DEMO-002) all Hindsight cross-checks match.

```bash
pip install -e .[dev]
pytest
```

94 tests using synthetic profiles built with real Chromium table names (no personal data).
They cover hashing, every acquisition status, originals left unchanged, evidence read-only,
custody tamper detection (edited and deleted lines), comparison counts, timeline ordering,
report rendering, the Findings tab, the export, the disk imager (hashes, bad-sector zero fill, refusals), deleted-row carving of History, and Hindsight / Volatility / TSK with their subprocess calls mocked. One test
runs the real Sleuth Kit on a small FAT image if `fls`, `icat` and mtools are installed.

Manual end-to-end check on a Windows VM: install both browsers, browse a few known sites in each
(including one Incognito/InPrivate window), download a file, add a bookmark, then run
`browserecon run-all` with browsers closed, and again with them open using `--live-mode shadow`.

## Limitations

* Cookie values, saved passwords and card numbers are encrypted (DPAPI / AES-GCM) and are not
  decrypted. Only counts and metadata are reported.
* SNSS session files are counted, not parsed (Hindsight parses them).
* Table names vary across Chromium versions; a missing table is reported, not treated as zero.
