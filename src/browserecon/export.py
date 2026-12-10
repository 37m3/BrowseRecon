"""Export a case's results in an organised form for people who want the data, not the report.

Two files are written to <case>/export/, from the same tables:

* <CASE>_export.xlsx  one Excel workbook, one tab per topic (Summary first), with frozen
                      headings, filters and Chrome / Edge colouring. Needs openpyxl.
* <CASE>_export.zip   the same tables as UTF-8 CSV files in numbered topic folders, plus a
                      README and SHA256SUMS.txt. Standard library only, so it always works.

Nothing is re-measured: every table is read from the case's existing output files. Both
exports are hashed and logged in the chain of custody.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .case import Case
from .hashing import sha256_file
from .report.render import gather


@dataclass
class Table:
    sheet: str                    # Excel tab name (<= 31 chars)
    path: str                     # path inside the ZIP
    columns: list[str]
    rows: list[list] = field(default_factory=list)
    about: str = ""               # one line shown in the README and the Summary tab


def _csv_rows(p: Path) -> tuple[list[str], list[list]]:
    if not p.exists():
        return [], []
    with open(p, newline="", encoding="utf-8") as fh:
        r = list(csv.reader(fh))
    return (r[0], r[1:]) if r else ([], [])


def _from_csv(sheet: str, path: str, src: Path, about: str) -> Table | None:
    cols, rows = _csv_rows(src)
    return Table(sheet, path, cols, rows, about) if cols else None


def _dicts(sheet: str, path: str, items: list[dict], about: str, columns: list[str] | None = None) -> Table | None:
    if not items:
        return None
    cols = columns or list(dict.fromkeys(k for it in items for k in it))
    return Table(sheet, path, cols, [[_cell(it.get(c)) for c in cols] for it in items], about)


def _cell(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return v


def build_tables(case: Case) -> list[Table]:
    d = gather(case, timeline_limit=0)
    out = case.root / "output"
    info = d["case"]
    tables: list[Table] = []

    # 1. Summary: case details, integrity verdict and the plain-English findings
    f = d["findings"]
    summ = [["Case", "Case ID", info.case_id], ["Case", "Examiner", info.examiner],
            ["Case", "Opened (UTC)", info.created_utc], ["Case", "Exported (UTC)", d["generated_utc"]],
            ["Case", "BrowseRecon", d["tool_version"]],
            ["Evidence", "Verdict", "Can be trusted" if f["integrity"]["ok"] else "Check before relying on it"]]
    summ += [["Evidence", "", line] for line in f["integrity"]["lines"]]
    summ += [["Evidence", "To look at", p] for p in f["integrity"]["problems"]]
    for c in f["cards"]:
        for it in c["items"]:
            summ.append([c["title"], {"chrome": "Chrome", "edge": "Edge"}.get(it.get("browser"), ""),
                         it["text"] + (f" {it['quote']}" if it.get("quote") else "")])
    tables.append(Table("Summary", "01_summary/summary.csv", ["Topic", "Browser / item", "Finding"], summ,
                        "Case details, whether the evidence can be trusted, and the findings in plain English."))

    # 2. Browsing
    comp = d.get("comparison") or {}
    tables.append(_dicts("Comparison", "02_browsing/comparison.csv", [
        {"artifact": r["label"], "chrome": r.get("chrome_count"), "edge": r.get("edge_count"),
         "chrome coverage": r.get("chrome_coverage"), "edge coverage": r.get("edge_coverage"),
         "partial total": "yes" if r.get("partial") else "",
         "difference (edge - chrome)": r.get("difference") if not r.get("partial") else r.get("difference_note"),
         "chrome location": r.get("chrome_path"),
         "edge location": r.get("edge_path"), "counted as": r.get("count_method"), "notes": r.get("notes")}
        for r in comp.get("rows", [])], "Record counts per artifact, Chrome vs Edge, with file locations."))
    timeline = _csv_rows(out / "analysis" / "timeline.csv")
    if timeline[0]:
        cols, rows = timeline
        ev = cols.index("event")
        tables.append(Table("Timeline", "02_browsing/timeline.csv", cols, rows,
                            "Every dated event from both browsers in one UTC timeline."))
        for name, path, kinds, about in (
                ("Searches", "02_browsing/searches.csv", {"search"}, "Search terms typed into a search engine."),
                ("Visits", "02_browsing/visits.csv", {"visit"}, "Page visits, with how each page was reached."),
                ("Downloads", "02_browsing/downloads.csv", {"download"}, "Downloaded files."),
                ("Cookies", "02_browsing/cookies.csv", {"cookie_created"}, "Cookies (names and sites only)."),
                ("Bookmarks", "02_browsing/bookmarks.csv", {"bookmark_added"}, "Bookmarks added.")):
            sel = [r for r in rows if r[ev] in kinds]
            if sel:
                tables.append(Table(name, path, cols, sel, about))
    tables.append(_from_csv("Deleted history", "02_browsing/deleted_history.csv", out / "analysis" / "deleted_history.csv",
                            "History entries recovered from deleted space of the History database (not in the live table)."))
    dh = (d.get("deleted_history") or {}).get("browsers") or {}
    tables.append(_dicts("History cleared", "02_browsing/history_cleared.csv", [
        {"browser": b, "profile": p, "last_clear_browsing_data_utc": r["cleared"].get("last_cleared_utc"),
         "boxes_ticked": ", ".join(r["cleared"].get("boxes_ticked") or []), "time_range": r["cleared"].get("time_period"),
         "deleted_urls_recovered": len(r["deleted"]), "older_copies_of_live_rows": r["older_copies_of_live_rows"]}
        for b, profs in dh.items() for p, r in profs.items()],
        "When 'Clear browsing data' was last used, and how many deleted History entries were recovered."))
    exts = [{"browser": b, "profile": prof, **e} for b, profs in (comp.get("extensions") or {}).items()
            for prof, items in profs.items() for e in items]
    tables.append(_dicts("Extensions", "02_browsing/extensions.csv", exts,
                         "Installed extensions, marked built-in or added by someone."))

    # 3. AI chatbots
    tables.append(_from_csv("AI conversations", "03_ai_chat/conversations.csv",
                            out / "analysis" / "ai_conversations.csv", "Chatbot conversations found in history."))
    tables.append(_from_csv("AI typed prompts", "03_ai_chat/typed_prompts.csv",
                            out / "analysis" / "ai_typed_text.csv", "Text typed into chatbot sites (Edge form data)."))
    storage = []
    for bp, e in ((d.get("aichat") or {}).get("profiles") or {}).items():
        for kind in ("local_storage", "session_storage", "indexeddb", "cookies"):
            storage += [{"browser_profile": bp, "store": kind, **x} for x in e.get(kind, [])]
    tables.append(_dicts("AI site storage", "03_ai_chat/site_storage.csv", storage,
                         "What chatbot sites stored in the browser (cookies by name, Local/Session Storage, IndexedDB)."))

    # 4. Keywords
    tables.append(_from_csv("Keyword hits", "04_keywords/keyword_hits.csv",
                            out / "analysis" / "keyword_hits.csv", "Examiner keywords found in the profile copies."))

    # 5. Memory
    mem = d.get("memory") or {}
    demo = "SYNTHETIC DEMO DATA (made-up memory image, not a real capture). " if mem.get("synthetic") else ""
    tables.append(_from_csv("Memory keyword hits", "05_memory/keyword_hits.csv",
                            out / "memory" / "memory_keyword_hits.csv", demo + "Examiner keywords found in browser process memory."))
    tables.append(_from_csv("Memory URLs", "05_memory/urls.csv", out / "memory" / "memory_urls.csv",
                            demo + "Web addresses found in browser process memory."))
    tables.append(_dicts("Memory processes", "05_memory/processes.csv", mem.get("processes") or [],
                         demo + "Browser processes in the memory image and whether each was examined."))

    # 6. Disk
    disk = d.get("disk") or {}
    tables.append(_dicts("Deleted files", "06_disk/deleted_files.csv", disk.get("deleted") or [],
                         "Deleted browser files found in the disk image."))
    acq = d.get("image_acq")
    if acq:
        keys = ["source", "read_from", "vss", "format", "path", "files", "bytes", "sha256", "md5",
                "verify_sha256", "verified", "bad_sectors", "started_utc", "finished_utc", "examiner", "description"]
        tables.append(Table("Disk image acquisition", "06_disk/image_acquisition.csv", ["Field", "Value"],
                            [[k, _cell(acq.get(k))] for k in keys if k in acq],
                            "How the disk image was made (browserecon image) and its hashes."))

    for off, u in (disk.get("unallocated") or {}).items():
        tables.append(_from_csv("Disk history rows" + (f" o{off}" if len(disk.get("unallocated") or {}) > 1 else ""),
                                f"06_disk/unallocated_history_rows_o{off}.csv", out / "disk" / f"unallocated_history_rows_o{off}.csv",
                                "Browser-history rows rebuilt from unallocated clusters of the disk image."))
    em = d.get("evidence_matrix")
    if em:
        flat = []
        for r in em["rows"]:
            row = {"keyword": r["keyword"]}
            for b, x in r["browsers"].items():
                for k, v in x.items():
                    row[f"{b} {k.replace('_', ' ')}"] = v
            if r.get("disk"):
                row.update({"disk unallocated": r["disk"]["unallocated"], "disk slack": r["disk"]["slack"],
                            "disk history rows": len(r["disk"]["history_rows"])})
            flat.append(row)
        tables.append(_dicts("Where found", "06_disk/where_found.csv", flat,
                             "For each examiner keyword: where it can still be found, per browser and on the disk image."))

    # 7. Integrity
    tables.append(_dicts("Soundness", "07_integrity/soundness.csv", (d.get("soundness") or {}).get("items", []),
                         "Forensic good-practice checks (ACPO, ISO/IEC 27037/27041, NIST SP 800-86)."))
    tables.append(_from_csv("Evidence files", "07_integrity/evidence_manifest.csv", case.manifest_path,
                            "Every acquired file with its SHA-256 before, after and of the copy."))
    tables.append(_dicts("Chain of custody", "07_integrity/chain_of_custody.csv", d.get("custody") or [],
                         "Every action taken on the case, in order; each entry holds the hash of the previous one."))
    return [t for t in tables if t is not None]


# ---------------------------------------------------------------------------------------------
def write_zip(case: Case, tables: list[Table], dest: Path) -> Path:
    sums = []
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for t in tables:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(t.columns); w.writerows(t.rows)
            data = buf.getvalue().encode("utf-8-sig")          # BOM: Excel opens UTF-8 correctly
            z.writestr(t.path, data)
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {t.path}")
        if case.custody_path.exists():
            z.write(case.custody_path, "07_integrity/chain_of_custody.jsonl")
            sums.append(f"{sha256_file(case.custody_path)}  07_integrity/chain_of_custody.jsonl")
        readme = [f"BrowseRecon export: case {case.info.case_id} (examiner {case.info.examiner})", "",
                  "All times are UTC. Files are UTF-8 CSV. SHA256SUMS.txt lists a hash for every file.", ""]
        folder = None
        for t in tables:
            top = t.path.split("/")[0]
            if top != folder:
                folder = top
                readme.append(f"{top}/")
            readme.append(f"  {t.path.split('/', 1)[1]:28} {len(t.rows):>7} rows  {t.about}")
        z.writestr("README.txt", "\n".join(readme) + "\n")
        z.writestr("SHA256SUMS.txt", "\n".join(sums) + "\n")
    return dest


def write_xlsx(case: Case, tables: list[Table], dest: Path) -> Path | None:
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError:
        return None
    wb = Workbook()
    wb.remove(wb.active)
    head = PatternFill("solid", fgColor="24292F")
    tint = {"chrome": PatternFill("solid", fgColor="E8F0FE"), "edge": PatternFill("solid", fgColor="E3F5EF")}
    contents = wb.create_sheet("Contents")
    contents.append([f"BrowseRecon export: case {case.info.case_id}"])
    contents["A1"].font = Font(bold=True, size=14)
    contents.append(["All times are UTC. Click a tab name to open it."])
    contents.append([])
    contents.append(["Tab", "Rows", "What it holds"])
    for c in contents[4]:
        c.font = Font(bold=True, color="FFFFFF"); c.fill = head
    for t in tables:
        name = t.sheet[:31]
        ws = wb.create_sheet(name)
        ws.append(t.columns)
        for r in t.rows:
            ws.append([("" if v is None else (v if isinstance(v, (int, float)) else str(v)[:32000])) for v in r])
        for c in ws[1]:
            c.font = Font(bold=True, color="FFFFFF"); c.fill = head
            c.alignment = Alignment(vertical="top", wrap_text=True)
        ws.freeze_panes = "A2"
        if t.rows:
            ws.auto_filter.ref = ws.dimensions
        bcol = next((i for i, c in enumerate(t.columns) if c.lower() in ("browser", "browser_profile")), None)
        if bcol is not None:
            for row in ws.iter_rows(min_row=2):
                b = str(row[bcol].value or "").split("/")[0].lower()
                if b in tint:
                    for c in row:
                        c.fill = tint[b]
        for i, col in enumerate(t.columns, start=1):
            width = max([len(str(col))] + [len(str(r[i - 1])) for r in t.rows[:500] if i - 1 < len(r)])
            ws.column_dimensions[get_column_letter(i)].width = min(max(10, width + 2), 80)
        if name == "Summary":
            ws.column_dimensions["C"].width = 120
            for row in ws.iter_rows(min_row=2):
                row[2].alignment = Alignment(wrap_text=True, vertical="top")
        contents.append([name, len(t.rows), t.about])
        cell = contents.cell(row=contents.max_row, column=1)
        cell.hyperlink = f"#'{name}'!A1"
        cell.font = Font(color="0563C1", underline="single")
    contents.column_dimensions["A"].width = 24
    contents.column_dimensions["B"].width = 8
    contents.column_dimensions["C"].width = 100
    wb.move_sheet("Contents", offset=-len(wb.sheetnames))
    wb.save(dest)
    return dest


def export_case(case: Case, formats: tuple[str, ...] = ("xlsx", "zip")) -> dict:
    tables = build_tables(case)
    out_dir = case.root / "export"
    out_dir.mkdir(exist_ok=True)
    stem = f"{case.info.case_id}_export"
    result: dict = {"tables": {t.sheet: len(t.rows) for t in tables}, "files": {}}
    if "zip" in formats:
        p = write_zip(case, tables, out_dir / f"{stem}.zip")
        result["files"]["zip"] = {"path": str(p), "sha256": sha256_file(p)}
    if "xlsx" in formats:
        p = write_xlsx(case, tables, out_dir / f"{stem}.xlsx")
        if p:
            result["files"]["xlsx"] = {"path": str(p), "sha256": sha256_file(p)}
        else:
            result["xlsx_skipped"] = "openpyxl not installed (pip install openpyxl)"
    case.custody.log("export", target=str(out_dir), details=result)
    return result
