"""browserecon command-line interface."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .case import Case, CaseError, resolve_case
from .custody import log_command


def _case(args) -> Case:
    case = resolve_case(args.case, getattr(args, "case_dir", None))
    if getattr(args, "examiner", None):
        case.custody.examiner = args.examiner  # who performed this step (custody transfer)
    log_command(case.custody)
    return case


def cmd_init(args) -> int:
    case = Case.create(args.case_dir, args.case_id, args.examiner, args.notes or "")
    print(f"Case created: {case.root}")
    return 0


def cmd_acquire(args, case: Case | None = None) -> int:
    from .acquisition import acquire, AcquisitionRefused
    from .discovery import discover
    case = case or _case(args)
    browsers = ["chrome", "edge"] if args.browser == "both" else [args.browser]
    profiles = discover(browsers, local_appdata=args.local_appdata, source_root=args.source_root,
                        profile_filter=args.profile)
    case.custody.log("discover", details={"browsers": browsers, "source_root": args.source_root,
                                          "profiles": [f"{p.browser}:{p.path}" for p in profiles]})
    if not profiles:
        print("No Chrome/Edge profiles found.", file=sys.stderr)
        return 2
    for p in profiles:
        print(f"  found {p.browser:6} {p.name:12} ({p.display_name})  {p.path}")
    try:
        res = acquire(case, profiles, live_mode=args.live_mode, skip_cache=args.skip_cache,
                      check_running=not args.source_root)
    except AcquisitionRefused as exc:
        case.custody.log("acquire.refused", details={"reason": str(exc)}, level="ERROR")
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3
    print(f"Acquired {len(res.records)} files: {res.counts()}")
    for r in res.flagged:
        print(f"  [{r.status}] {r.browser}/{r.profile}/{r.relative_path}  {r.error or ''}")
    return 1 if any(r.status == "COPY_MISMATCH" for r in res.records) else 0


def cmd_verify(args, case: Case | None = None) -> int:
    from .acquisition import verify_evidence
    case = case or _case(args)
    res = verify_evidence(case)
    out = case.out("analysis") / "verify.json"
    out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(f"Evidence files verified: {res['verified']}  mismatched: {len(res['mismatched'])}  "
          f"missing: {len(res['missing'])}  custody chain: {'OK' if res['custody_chain_ok'] else 'BROKEN'}")
    for p in res["custody_problems"]:
        print("  " + p)
    return 0 if not res["mismatched"] and not res["missing"] and res["custody_chain_ok"] else 1


def cmd_parse(args, case: Case | None = None) -> int:
    from .integrations import hindsight
    case = case or _case(args)
    res = hindsight.run(case, timeout=args.timeout)
    (case.out("hindsight") / "hindsight_results.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
    if res["status"] == "not_run":
        print(f"Hindsight skipped: {res['reason']}")
        return 0
    for prof, r in res["profiles"].items():
        print(f"  {prof}: {r['status']}")
    return 0


def cmd_compare(args, case: Case | None = None) -> int:
    from .compare import build_comparison, format_table
    from .timeline import build_timeline
    case = case or _case(args)
    from . import deleted_history
    result = build_comparison(case)
    dh = deleted_history.run(case)
    events = build_timeline(case)
    print(format_table(result))
    print("\nExtensions (built in vs added):")
    for b, profs in result["extensions"].items():
        for prof, exts in profs.items():
            live = [e for e in exts if e["category"] != "residual"]
            builtin = sum(e["category"] in ("built-in", "pre-installed") for e in live)
            print(f"  {b}/{prof}: {len(live)} total, {builtin} built in / pre-installed, "
                  f"{sum(e['added'] for e in live)} added")
            for e in live:
                if e["added"]:
                    print(f"    ADDED  {e['name'] or '?'}  [{e['category']}] {e['id']} "
                          f"installed {e['install_time_utc'] or '?'}")
    print("\nDeleted history:")
    for b, profs in dh["browsers"].items():
        for prof, r in profs.items():
            c = r["cleared"].get("last_cleared_utc")
            print(f"  {b}/{prof}: {len(r['deleted'])} deleted URLs recovered from History"
                  f" ({sum(1 for x in r['deleted'] if x.get('last_visit_utc'))} with title and time); "
                  f"last cleared: {c or 'never recorded'}")
    print(f"\nTimeline: {len(events)} events -> output/analysis/timeline.csv")
    return 0


def cmd_memory(args, case: Case | None = None) -> int:
    from .integrations import volatility
    case = case or _case(args)
    from .keywords import load_keywords
    kws = load_keywords(getattr(args, "keyword", None), getattr(args, "keywords_file", None))
    if getattr(args, "demo", False) or str(args.memory_image or "").lower() == "demo":
        from . import demo_memory
        args.memory_image = str(demo_memory.make_image(case.root / "demo" / "SYNTHETIC_DEMO_memory.img"))
        kws = list(dict.fromkeys((kws or []) + demo_memory.DEMO_KEYWORDS))
        print("*** SYNTHETIC DEMO memory image (not a real capture): " + args.memory_image + " ***")
    elif not args.memory_image:
        print("Error: --image is required (or --demo for the synthetic demo image)", file=sys.stderr)
        return 2
    res = volatility.run(case, args.memory_image, keep_dumps=args.keep_dumps, max_pids=args.max_pids,
                         keywords=kws or None, dump_method=getattr(args, "dump_method", "vad"),
                         psscan=not getattr(args, "no_psscan", False),
                         browsers=getattr(args, "mem_browser", None), pids=getattr(args, "pid", None),
                         merge=not getattr(args, "no_merge", False))
    if res["status"] != "ran":
        print(f"Memory analysis {res['status']}: {res.get('reason')}")
        (case.out("memory") / "memory_summary.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        return 0 if res["status"] == "not_run" else 1
    procs = res["processes"]
    print(f"  browser processes: {len(procs)} found ({sum(p.get('status') == 'ok' for p in procs)} dumped, "
          f"{sum(p.get('status') == 'exited' for p in procs)} already exited, "
          f"{sum(p.get('found_by') == ['psscan'] for p in procs)} found only by psscan"
          + (f", {sum(1 for p in procs if p.get('from_previous_run'))} kept from an earlier run of this image"
             if any(p.get('from_previous_run') for p in procs) else "") + ")")
    for b, s in res["browsers"].items():
        print(f"  {b}: {s['unique_urls']} unique URLs in RAM")
    if res.get("keywords"):
        for b, counts in res["keywords"]["matches"].items():
            print(f"  {b}: keyword matches in RAM: " + ", ".join(f"{k!r}={n}" for k, n in counts.items()))
    return 0


def cmd_aichat(args, case: Case | None = None) -> int:
    from .aichat import analyze
    case = case or _case(args)
    res = analyze(case)
    print("\nAI chatbot activity:")
    for bp, e in res["profiles"].items():
        s = e["summary"]
        print(f"  {bp}: services={', '.join(s['services']) or 'none'} visits={s['visits']} "
              f"conversations={s['conversations']} cookies={s['cookies']} "
              f"local_storage={s['local_storage_keys']} session_storage={s['session_storage_keys']} "
              f"indexeddb_records={s['indexeddb_records']}")
        for c in e["conversations"]:
            print(f"    {c['service']} {c['conversation_id']}  \"{c['title'] or ''}\"  first {c['first_utc']}")
        for t in e["typed_text"]:
            print(f"    typed on {t['domain']} ({t['field_label']}) at {t['created_utc']}: {t['text'][:120]}")
    return 0


def cmd_search(args, case: Case | None = None) -> int:
    from .keywords import load_keywords
    from .search import search_profiles
    case = case or _case(args)
    kws = load_keywords(getattr(args, "keyword", None), getattr(args, "keywords_file", None))
    if not kws:
        print("No keywords given (--keyword or --keywords-file).")
        return 2
    res = search_profiles(case, kws)
    print(f"\nKeyword search in profile copies: {res['files_with_hits']} file(s) with hits")
    for k, n in res["total_matches"].items():
        print(f"  {k!r}: {n} match(es)")
    shown = set()
    for h in res["hits"]:
        key = (h["browser"], h["file"], h["keyword"])
        if key in shown:
            continue
        shown.add(key)
        print(f"    {h['browser']}/{h['profile']} {h['file']} [{h['method']}] {h['keyword']!r}: {h['context'][:100]}")
    return 0


def cmd_disk(args, case: Case | None = None) -> int:
    from .integrations import sleuthkit
    case = case or _case(args)
    from .keywords import load_keywords
    kws = load_keywords(getattr(args, "keyword", None), getattr(args, "keywords_file", None))
    res = sleuthkit.run(case, args.disk_image, offset=args.offset, slack=not args.no_slack, unallocated=not args.no_unallocated,
                        recover_realloc=args.recover_realloc, keywords=kws or None)
    if res["status"] != "ran":
        print(f"Disk analysis {res['status']}: {res.get('reason')}")
        (case.out("disk") / "disk_summary.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
        return 0
    print(f"  deleted entries: {res['deleted_counts']}  recovered: {res['recovered_counts']}")
    for label in ("slack", "unallocated"):
        for off, sl in res.get(label, {}).items():
            print(f"  {label} (offset {off}): rc={sl.get('returncode')} bytes={sl.get('bytes')} "
                  f"non-zero={sl.get('nonzero_bytes')} unique URLs={sl['unique_urls']} "
                  f"SQLite headers={sl['sqlite_headers']} History rows={sl.get('history_rows', 0)} {sl.get('note') or ''}")
            if sl.get("keywords"):
                print("    keyword matches: " + ", ".join(f"{k!r}={n}" for k, n in sl["keywords"]["matches"].items()))
    return 0


def cmd_image(args, case: Case | None = None) -> int:
    from . import imaging
    if args.list:
        print(imaging.list_sources())
        return 0
    if not (args.case and args.source and args.out):
        print("Error: --case, --source and --out are needed (or use --list)", file=sys.stderr)
        return 2
    case = case or _case(args)
    last = [-1]

    def progress(done, total):
        pct = int(done * 100 / total) if total else 100
        if pct // 5 != last[0]:
            last[0] = pct // 5
            print(f"  {pct:3d}%  {done / 2**20:,.0f} / {total / 2**20:,.0f} MiB", flush=True)

    try:
        res = imaging.acquire_image(case, args.source, args.out, fmt=args.format, use_vss=args.vss,
                                    description=args.description or "", progress=progress)
    except imaging.ImagingError as exc:
        case.custody.log("image.refused", details={"reason": str(exc)}, level="WARN")
        print(f"Imaging refused: {exc}", file=sys.stderr)
        return 3
    if res["format"] == "raw":
        print(f"Image: {res['path']}  ({res['bytes']:,} bytes)")
        print(f"  SHA-256 {res['sha256']}\n  MD5     {res['md5']}")
        print(f"  verified: {'yes, re-hash matches' if res['verified'] else 'NO - re-hash differs'}")
        if res["bad_sectors"]:
            print(f"  unreadable sectors written as zeros: {sum(n for _, n in res['bad_sectors'])}")
        image = res["path"]
    else:
        print("E01 files: " + ", ".join(res["files"]))
        print(f"  SHA-256 {res.get('sha256')}\n  MD5     {res.get('md5')}")
        v = res.get("verified")
        print("  verified: " + ("yes, ewfverify hash matches" if v else "not checked (ewfverify not found)"
                                if v is None else "NO - ewfverify hash differs"))
        image = res["files"][0] if res["files"] else None
    if args.analyse and image:
        args.disk_image = image
        for k in ("offset", "no_slack", "no_unallocated", "recover_realloc"):
            setattr(args, k, getattr(args, k, None) or (None if k == "offset" else False))
        cmd_disk(args, case)
    return 1 if res.get("verified") is False else 0


def cmd_report(args, case: Case | None = None) -> int:
    from .report.render import render
    case = case or _case(args)
    out = render(case, timeline_limit=args.timeline_limit)
    sound = json.loads((case.out("analysis") / "soundness.json").read_text(encoding="utf-8"))
    print("Forensic soundness: " + ", ".join(f"{v} {k}" for k, v in sound["summary"].items() if v))
    for i in sound["items"]:
        if i["status"] in ("warn", "fail"):
            print(f"  {i['status'].upper()} {i['id']} {i['criterion']}: {i['evidence']}")
    print(f"Report: {out}")
    if not getattr(args, "no_export", False):   # the report's Excel / ZIP buttons link to these files
        try:
            cmd_export(args, case)
        except Exception as exc:          # the export is a convenience; never fail the report on it
            case.custody.log("export.error", details={"error": repr(exc)}, level="ERROR")
            print(f"  export failed: {exc!r}")
    return 0


def cmd_export(args, case: Case | None = None) -> int:
    from .export import export_case
    case = case or _case(args)
    fmts = tuple(args.format) if getattr(args, "format", None) else ("xlsx", "zip")
    res = export_case(case, fmts)
    for kind, f in res["files"].items():
        print(f"Export ({kind}): {f['path']}")
    if res.get("xlsx_skipped"):
        print(f"  Excel export skipped: {res['xlsx_skipped']}")
    print("  " + ", ".join(f"{k} {n}" for k, n in res["tables"].items()))
    return 0


def cmd_run_all(args) -> int:
    case_root = Path(args.case_dir) / args.case_id
    case = Case(case_root) if (case_root / "case.json").exists() else \
        Case.create(args.case_dir, args.case_id, args.examiner, args.notes or "")
    log_command(case.custody)
    rc = cmd_acquire(args, case)
    if rc in (2, 3):
        return rc
    cmd_parse(args, case)
    cmd_compare(args, case)
    for step in ([cmd_aichat] + ([cmd_search] if args.keyword or args.keywords_file else [])):
        try:
            step(args, case)
        except Exception as exc:          # optional analysis must not stop the pipeline
            case.custody.log(f"{step.__name__}.error", details={"error": repr(exc)}, level="ERROR")
            print(f"  {step.__name__} failed: {exc!r}")
    if args.memory_image:
        cmd_memory(args, case)
    if args.disk_image:
        cmd_disk(args, case)
    v = cmd_verify(args, case)
    cmd_report(args, case)                # also writes the export (Excel + ZIP)
    return v or rc


def cmd_deps(_args) -> int:
    from .integrations.deps import detect_all
    deps = detect_all()
    for name, d in deps.items():
        state = f"{d.version or 'installed'}" if d.available else f"MISSING  ({d.hint})" if d.hint else "MISSING"
        print(f"  {name:12} {state}  {d.location or ''}")
    return 0 if deps["jinja2"].available and deps["psutil"].available else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="browserecon", description="BrowseRecon: Chrome vs Edge (SEC-435)")
    p.add_argument("--version", action="version", version=f"browserecon {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def case_args(sp, examiner_required=False):
        sp.add_argument("--case", required=True, help="Case folder path, or case ID with --case-dir")
        sp.add_argument("--case-dir", help="Parent folder holding cases")
        sp.add_argument("--examiner", required=examiner_required,
                        help="Examiner performing this step (defaults to the case examiner)")

    def keyword_args(sp):
        sp.add_argument("--keyword", action="append", help="Text to search for (repeatable), e.g. words of a prompt")
        sp.add_argument("--keywords-file", help="UTF-8 file with one keyword per line")

    def acquire_args(sp):
        sp.add_argument("--browser", choices=["chrome", "edge", "both"], default="both")
        sp.add_argument("--profile", help="Only this profile (folder or display name)")
        sp.add_argument("--source-root", help="Offline root containing Users\\ (e.g. a mounted image)")
        sp.add_argument("--local-appdata", help="Override %%LOCALAPPDATA%% (live system)")
        sp.add_argument("--live-mode", choices=["refuse", "shadow", "best-effort"], default="refuse",
                        help="If a browser is running: refuse (default), copy from a Volume Shadow Copy "
                             "(admin), or copy what is readable and flag the rest")
        sp.add_argument("--skip-cache", action="store_true", help="Do not copy Cache / Code Cache / GPUCache")

    sp = sub.add_parser("init", help="Create a case folder")
    sp.add_argument("--case-id", required=True)
    sp.add_argument("--examiner", required=True)
    sp.add_argument("--case-dir", required=True)
    sp.add_argument("--notes")
    sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("acquire", help="Copy and hash Chrome/Edge profiles")
    case_args(sp); acquire_args(sp); sp.set_defaults(func=cmd_acquire)

    sp = sub.add_parser("verify", help="Re-hash evidence and check the custody chain")
    case_args(sp); sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("parse", help="Run Hindsight on each profile")
    case_args(sp); sp.add_argument("--timeout", type=int, default=3600); sp.set_defaults(func=cmd_parse)

    sp = sub.add_parser("compare", help="Build the comparison table and timeline")
    case_args(sp); sp.set_defaults(func=cmd_compare)

    sp = sub.add_parser("memory", help="Volatility 3: browser URLs in a memory image")
    case_args(sp)
    sp.add_argument("--image", dest="memory_image", help="Memory image (raw / .mem / .vmem / .dmp)")
    sp.add_argument("--demo", action="store_true",
                    help="Use a small SYNTHETIC demo image (not a real capture) to show the memory step in seconds")
    sp.add_argument("--keep-dumps", action="store_true", help="Keep per-process dumps (large)")
    sp.add_argument("--max-pids", type=int)
    sp.add_argument("--dump-method", choices=["vad", "memmap"], default="vad",
                    help="vad (default): the process's own memory regions; memmap: everything mapped, "
                         "including kernel pages shared by all processes")
    sp.add_argument("--no-psscan", action="store_true",
                    help="Use only windows.pslist to find processes (faster, can miss some)")
    sp.add_argument("--browser", dest="mem_browser", action="append", choices=["chrome", "edge"],
                    help="Only dump this browser's processes (repeatable); all are still listed")
    sp.add_argument("--pid", type=int, action="append", help="Only dump these PIDs (repeatable)")
    sp.add_argument("--no-merge", action="store_true",
                    help="With --browser/--pid: do not keep an earlier run's results for the other "
                         "processes of the same image")
    keyword_args(sp)
    sp.set_defaults(func=cmd_memory)

    sp = sub.add_parser("aichat", help="AI chatbot activity (ChatGPT, Gemini, Claude, Copilot...) in the profiles")
    case_args(sp); sp.set_defaults(func=cmd_aichat)

    sp = sub.add_parser("search", help="Keyword search in the profile copies (incl. decompressed LevelDB)")
    case_args(sp)
    keyword_args(sp)
    sp.set_defaults(func=cmd_search)

    sp = sub.add_parser("disk", help="Sleuth Kit: deleted files and slack space in a disk image")
    case_args(sp)
    sp.add_argument("--image", dest="disk_image", required=True)
    sp.add_argument("--offset", type=int, help="Partition start sector (default: from mmls)")
    sp.add_argument("--no-slack", action="store_true", help="Skip the slack-space scan")
    sp.add_argument("--no-unallocated", action="store_true", help="Skip the unallocated-space scan")
    sp.add_argument("--recover-realloc", action="store_true", help="Also icat reallocated MFT entries")
    keyword_args(sp)
    sp.set_defaults(func=cmd_disk)

    sp = sub.add_parser("image", help="Make a disk / volume image (raw dd, or E01 with ewfacquire) for the disk step")
    sp.add_argument("--case", help="Case folder path, or case ID with --case-dir")
    sp.add_argument("--case-dir", help="Parent folder holding cases")
    sp.add_argument("--examiner", help="Examiner performing this step (defaults to the case examiner)")
    sp.add_argument("--list", action="store_true", help="List disks and volumes to choose --source")
    sp.add_argument("--source", help="Disk number (1), PhysicalDrive1, a volume (E:), or an image/VHD file")
    sp.add_argument("--out", help="Image file to create, on a different drive from the source")
    sp.add_argument("--format", choices=["raw", "e01"], default="raw",
                    help="raw (built in, dd-style) or e01 (needs ewfacquire from libewf on PATH)")
    sp.add_argument("--vss", action="store_true",
                    help="Image a Volume Shadow Copy of the --source volume (live C:, admin)")
    sp.add_argument("--description", help="Text stored with the image (e.g. exhibit number)")
    sp.add_argument("--analyse", action="store_true", help="Run the Sleuth Kit disk step on the new image")
    sp.add_argument("--offset", type=int, help="With --analyse: partition start sector")
    sp.set_defaults(func=cmd_image)

    sp = sub.add_parser("report", help="Generate the HTML report")
    case_args(sp)
    sp.add_argument("--timeline-limit", type=int, default=3000, help="Max timeline rows in HTML (0 = all)")
    sp.add_argument("--no-export", action="store_true",
                    help="Do not also write the Excel / ZIP export the report's buttons link to")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("export", help="Export all results: Excel workbook (one tab per topic) + ZIP of CSV folders")
    case_args(sp)
    sp.add_argument("--format", action="append", choices=["xlsx", "zip"],
                    help="Only this format (repeatable). Default: both")
    sp.set_defaults(func=cmd_export)

    sp = sub.add_parser("run-all", help="init (if needed), acquire, parse, compare, [memory], [disk], verify, report, export")
    sp.add_argument("--case-id", required=True)
    sp.add_argument("--examiner", required=True)
    sp.add_argument("--case-dir", required=True)
    sp.add_argument("--notes")
    acquire_args(sp)
    sp.add_argument("--memory-image", help="Memory image, or 'demo' for the SYNTHETIC demo image")
    sp.add_argument("--disk-image")
    sp.add_argument("--offset", type=int); sp.add_argument("--no-slack", action="store_true")
    sp.add_argument("--no-unallocated", action="store_true")
    sp.add_argument("--recover-realloc", action="store_true")
    keyword_args(sp)
    sp.add_argument("--keep-dumps", action="store_true"); sp.add_argument("--max-pids", type=int)
    sp.add_argument("--timeout", type=int, default=3600)
    sp.add_argument("--timeline-limit", type=int, default=3000)
    sp.set_defaults(func=cmd_run_all)

    sub.add_parser("start", help="Guided run: asks a few questions, then runs everything (same as no arguments)")

    sp = sub.add_parser("deps", help="Show optional tools and versions")
    sp.set_defaults(func=cmd_deps)
    return p


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv or argv == ["start"]:      # no arguments: guided one-command run
        from .wizard import run
        return run()
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CaseError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
