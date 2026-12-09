"""Case folder model."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, asdict
from pathlib import Path

from . import __version__
from .custody import CustodyLog
from .timeutil import utc_now_iso

CASE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SUBDIRS = ["custody", "evidence", "working", "manifests", "output/hindsight",
           "output/memory", "output/disk", "output/analysis", "report"]


class CaseError(Exception):
    pass


@dataclass
class CaseInfo:
    case_id: str
    examiner: str
    created_utc: str
    tool_version: str
    notes: str = ""


class Case:
    def __init__(self, root: str | Path):
        self.root = Path(root)
        meta = self.root / "case.json"
        if not meta.exists():
            raise CaseError(f"No case.json in {self.root}. Run 'browserecon init' first.")
        self.info = CaseInfo(**json.loads(meta.read_text(encoding="utf-8")))
        self.custody = CustodyLog(self.custody_path, self.info.case_id, self.info.examiner)

    # ----- paths -----
    @property
    def custody_path(self) -> Path:
        return self.root / "custody" / "chain_of_custody.jsonl"

    @property
    def evidence_dir(self) -> Path:
        return self.root / "evidence"

    @property
    def working_dir(self) -> Path:
        return self.root / "working"

    @property
    def manifest_path(self) -> Path:
        return self.root / "manifests" / "acquisition_manifest.csv"

    @property
    def acquisition_json(self) -> Path:
        return self.root / "manifests" / "acquisition_summary.json"

    def out(self, *parts: str) -> Path:
        p = self.root.joinpath("output", *parts)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def report_dir(self) -> Path:
        return self.root / "report"

    # ----- creation -----
    @classmethod
    def create(cls, case_dir: str | Path, case_id: str, examiner: str, notes: str = "") -> "Case":
        if not CASE_ID_RE.match(case_id):
            raise CaseError("Case ID may only contain letters, digits, '.', '_' and '-'.")
        if not examiner.strip():
            raise CaseError("Examiner name is required.")
        root = Path(case_dir) / case_id
        if (root / "case.json").exists():
            raise CaseError(f"Case already exists at {root}")
        for sub in SUBDIRS:
            (root / sub).mkdir(parents=True, exist_ok=True)
        info = CaseInfo(case_id, examiner.strip(), utc_now_iso(), __version__, notes)
        (root / "case.json").write_text(json.dumps(asdict(info), indent=2), encoding="utf-8")
        case = cls(root)
        case.custody.log("case.init", target=str(root), details={"notes": notes}, env=True)
        return case


def resolve_case(case_arg: str, case_dir: str | None) -> Case:
    p = Path(case_arg)
    if (p / "case.json").exists():
        return Case(p)
    if case_dir and (Path(case_dir) / case_arg / "case.json").exists():
        return Case(Path(case_dir) / case_arg)
    raise CaseError(f"Case '{case_arg}' not found (pass the case folder path, or --case-dir).")
