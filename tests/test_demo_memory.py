"""Synthetic demo memory image: runs the memory step without Volatility, clearly labelled."""
import json

from browserecon.cli import main
from browserecon.custody import read_entries
from browserecon import demo_memory


def test_demo_memory_end_to_end(case, monkeypatch):
    from browserecon.integrations import volatility
    from browserecon.integrations.deps import Dep
    monkeypatch.setattr(volatility, "detect_volatility", lambda: Dep("volatility3", False, None, None, "x"))
    assert main(["memory", "--case", str(case.root), "--demo"]) == 0
    s = json.loads((case.out("memory") / "memory_summary.json").read_text())
    assert s["synthetic"] is True and "SYNTHETIC" in s["image"]
    procs = {p["pid"]: p for p in s["processes"]}
    assert procs[4720]["status"] == "exited" and procs[5344]["found_by"] == ["psscan"]
    assert procs[5344]["status"] == "ok" and s["browsers"]["edge"]["unique_urls"] >= 3
    assert s["keywords"]["matches"]["chrome"]["synthetic demo prompt"] > 0
    assert any(e["action"] == "memory.synthetic" and e["level"] == "WARN" for e in read_entries(case.custody.path))
    from browserecon.report.render import render
    html = render(case).read_text(encoding="utf-8")
    assert "SYNTHETIC DEMO DATA - not a real memory capture" in html
    assert "Explain how NTFS stores deleted files (synthetic demo prompt)" in html
    assert "Computer memory (RAM) - SYNTHETIC DEMO" in html


def test_real_image_not_mistaken(tmp_path):
    f = tmp_path / "mem.raw"
    f.write_bytes(b"\0" * 4096)
    assert not demo_memory.is_synthetic(f)
    assert demo_memory.is_synthetic(demo_memory.make_image(tmp_path / "d.img"))
