"""Build the Chrome vs Edge comparison table from the working copies."""
from __future__ import annotations

import csv
import json
from dataclasses import asdict
from pathlib import Path

from .artifacts import ARTIFACTS, display_path
from .case import Case
from .counting import count_profile
from .extensions import profile_extensions
from .hashing import sha256_file

BROWSERS = ("chrome", "edge")
CSV_FIELDS = ["artifact", "label", "format", "chrome_path", "edge_path", "chrome_count",
              "edge_count", "chrome_coverage", "edge_coverage", "partial", "difference",
              "difference_note", "count_method", "notes"]


def working_profiles(case: Case) -> dict[str, list[Path]]:
    out: dict[str, list[Path]] = {b: [] for b in BROWSERS}
    for b in BROWSERS:
        d = case.working_dir / b
        if d.is_dir():
            out[b] = sorted(p for p in d.iterdir() if p.is_dir())
    return out


def build_comparison(case: Case) -> dict:
    profiles = working_profiles(case)
    per_profile: dict[str, dict[str, dict]] = {b: {} for b in BROWSERS}
    extensions: dict[str, dict[str, list]] = {b: {} for b in BROWSERS}
    for b, dirs in profiles.items():
        for d in dirs:
            per_profile[b][d.name] = {k: asdict(v) for k, v in count_profile(d, b).items()}
            extensions[b][d.name] = profile_extensions(d)

    rows = []
    for art in ARTIFACTS:
        row = {"artifact": art.key, "label": art.label, "format": art.kind,
               "count_method": art.method, "notes": art.notes}
        for b in BROWSERS:
            if b not in art.browsers:
                row[f"{b}_path"], row[f"{b}_count"], row[f"{b}_profiles"] = "n/a", None, {}
                continue
            results = {p: r[art.key] for p, r in per_profile[b].items() if art.key in r}
            used = next((r["rel_path"] for r in results.values() if r["rel_path"]), None)
            row[f"{b}_path"] = display_path(b, art, used)
            counts = [r["count"] for r in results.values() if r["count"] is not None]
            row[f"{b}_count"] = sum(counts) if counts else None
            total = len(per_profile[b])
            failed = [p for p, r in results.items() if r.get("error")]
            ok = total - len(failed)
            row[f"{b}_partial"] = bool(failed)
            row[f"{b}_coverage"] = (f"{ok} of {total} profiles counted" if total else "no profiles") + \
                (f" ({', '.join(failed)} unreadable)" if failed else "")
            row[f"{b}_profiles"] = {p: {"count": r["count"], "extra": r["extra"],
                                        "exists": r["exists"], "error": r["error"]}
                                    for p, r in results.items()}
        c, e = row["chrome_count"], row["edge_count"]
        partial = [b for b in BROWSERS if row.get(f"{b}_partial")]
        row["partial"] = bool(partial)
        if partial:
            row["difference"] = None              # a total from fewer profiles is not comparable
            row["difference_note"] = ("not compared: " + " and ".join(b.capitalize() for b in partial)
                                      + " total is partial (" + "; ".join(row[f"{b}_coverage"] for b in partial) + ")")
        else:
            row["difference"] = (e - c) if isinstance(c, int) and isinstance(e, int) else None
            row["difference_note"] = ""
        rows.append(row)

    result = {"profiles": {b: [d.name for d in v] for b, v in profiles.items()},
              "rows": rows, "extensions": extensions}
    out = case.out("analysis")
    jpath, cpath = out / "comparison.json", out / "comparison.csv"
    jpath.write_text(json.dumps(result, indent=2), encoding="utf-8")
    with open(cpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    case.custody.log("compare", target=str(jpath),
                     details={"profiles": result["profiles"], "json_sha256": sha256_file(jpath),
                              "csv_sha256": sha256_file(cpath)})
    return result


def format_table(result: dict) -> str:
    """Plain-text table for the console."""
    headers = ["Artifact", "Location (relative to profile)", "Chrome", "Edge"]
    lines = []
    marker = "<Profile>\\"
    for r in result["rows"]:
        c_rel = r["chrome_path"].split(marker, 1)[-1]
        e_rel = r["edge_path"].split(marker, 1)[-1]
        if r["chrome_path"] == "n/a":
            rel = e_rel + "  (Edge only)"
        elif r["edge_path"] == "n/a":
            rel = c_rel + "  (Chrome only)"
        elif c_rel != e_rel:
            rel = f"Chrome: {c_rel} / Edge: {e_rel}"
        else:
            rel = c_rel
        fmt = lambda v, b: ("-" if v is None else str(v)) + (" (partial)" if r.get(f"{b}_partial") else "")
        lines.append([r["label"], rel, fmt(r["chrome_count"], "chrome"), fmt(r["edge_count"], "edge")])
    widths = [max(len(h), *(len(l[i]) for l in lines)) for i, h in enumerate(headers)]
    sep = "-+-".join("-" * w for w in widths)
    def line(cells):
        return " | ".join(c.ljust(widths[i]) for i, c in enumerate(cells))
    return "\n".join([line(headers), sep] + [line(l) for l in lines])
