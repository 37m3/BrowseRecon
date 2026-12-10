"""Render the self-contained HTML report from the files in the case folder."""
from __future__ import annotations

import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..extensions import CATEGORY_HELP
from .findings import build_findings
from ..soundness import assess
from .. import __version__
from ..case import Case
from ..custody import read_entries, verify_chain
from ..hashing import sha256_file
from ..integrations.deps import detect_all
from ..timeutil import utc_now_iso

TEMPLATES = Path(__file__).parent / "templates"
ICONS = Path(__file__).parent / "icons"


def browser_icons() -> dict[str, str]:
    """Small Chrome / Edge badges as data: URIs, so the report stays a single self-contained file."""
    from urllib.parse import quote
    return {b: "data:image/svg+xml," + quote((ICONS / f"{b}.svg").read_text(encoding="utf-8").strip(), safe="")
            for b in ("chrome", "edge")}


def _json(p: Path) -> dict | None:
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def _csv(p: Path) -> list[dict]:
    if not p.exists():
        return []
    with open(p, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def gather(case: Case, timeline_limit: int = 3000) -> dict:
    manifest = _csv(case.manifest_path)
    status_counts = Counter(r["status"] for r in manifest)
    flagged = [r for r in manifest if r["status"] in ("COPY_MISMATCH", "SOURCE_CHANGED", "LOCKED_SKIPPED")]
    timeline = _csv(case.root / "output" / "analysis" / "timeline.csv")
    per_day: dict[str, Counter] = defaultdict(Counter)
    for e in timeline:
        per_day[e["utc"][:10]][e["browser"]] += 1
    days = sorted(per_day)
    max_day = max((sum(c.values()) for c in per_day.values()), default=1)
    entries = read_entries(case.custody_path)
    chain_ok, chain_problems = verify_chain(case.custody_path)
    data = {
        "case": case.info,
        "generated_utc": utc_now_iso(),
        "tool_version": __version__,
        "deps": detect_all(),
        "env": next((e.get("env") for e in entries if e.get("env")), {}),
        "acquisition": _json(case.acquisition_json) or {"profiles": []},
        "manifest": manifest,
        "status_counts": dict(status_counts),
        "flagged": flagged,
        "verify": _json(case.root / "output" / "analysis" / "verify.json"),
        "comparison": _json(case.root / "output" / "analysis" / "comparison.json"),
        "timeline": timeline[:timeline_limit] if timeline_limit else timeline,
        "timeline_total": len(timeline),
        "extension_categories": CATEGORY_HELP,
        "soundness": assess(case),
        "aichat": _json(case.root / "output" / "analysis" / "ai_chat.json"),
        "keywords": _json(case.root / "output" / "analysis" / "keyword_summary.json"),
        "timeline_event_types": sorted({e["event"] for e in timeline}),
        "activity": [(d, per_day[d].get("chrome", 0), per_day[d].get("edge", 0)) for d in days],
        "activity_max": max_day or 1,
        "hindsight": _json(case.root / "output" / "hindsight" / "hindsight_results.json"),
        "memory": _json(case.root / "output" / "memory" / "memory_summary.json"),
        "disk": _json(case.root / "output" / "disk" / "disk_summary.json"),
        "deleted_history": _json(case.root / "output" / "analysis" / "deleted_history.json"),
        "image_acq": _json(case.root / "output" / "disk" / "image_acquisition.json"),
        "custody": entries,
        "chain_ok": chain_ok,
        "chain_problems": chain_problems,
    }
    mem = data.get("memory") or {}
    for b, st in (mem.get("browsers") or {}).items():   # how many of each browser's processes were examined
        procs = [p for p in mem.get("processes") or [] if p.get("browser") == b]
        st["examined"] = sum(1 for p in procs if p.get("status") in ("ok", "partial"))
        st["not_selected"] = sum(1 for p in procs if p.get("status") == "not selected")
    from ..deleted_history import evidence_matrix
    data["evidence_matrix"] = evidence_matrix(case)
    data["findings"] = build_findings(data, timeline)
    data["icons"] = browser_icons()
    return data


def render(case: Case, timeline_limit: int = 3000) -> Path:
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)),
                      autoescape=select_autoescape(["html", "j2"]))
    env.filters["fmtnum"] = lambda v: "–" if v is None or v == "" else f"{v:,}" if isinstance(v, int) else v
    html = env.get_template("report.html.j2").render(**gather(case, timeline_limit))
    case.report_dir.mkdir(parents=True, exist_ok=True)
    out = case.report_dir / "report.html"
    out.write_text(html, encoding="utf-8")
    case.custody.log("report.generate", target=str(out), details={"sha256": sha256_file(out)})
    return out
