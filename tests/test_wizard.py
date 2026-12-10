"""Guided one-command run."""
from browserecon import wizard


def test_wizard_runs_everything(tmp_path, source_tree, monkeypatch):
    answers = iter(["W-001", "Tester", str(tmp_path / "cases"), "", "both", str(source_tree),
                    "", "alpha, beta", "", ""])
    monkeypatch.setattr(wizard, "close_browsers", lambda *a, **k: None)
    rc = wizard.run(inp=lambda _p: next(answers), open_report=False)
    assert rc in (0, 1)
    case = tmp_path / "cases" / "W-001"
    assert (case / "report" / "report.html").exists()
    assert (case / "export" / "W-001_export.xlsx").exists()


def test_build_argv():
    argv = wizard.build_argv({"case_id": "C1", "examiner": "E", "case_dir": "D", "browser": "edge",
                              "live_mode": "refuse", "skip_cache": True, "keywords": ["a b"],
                              "memory_image": "m.raw", "disk_image": "", "source_root": ""})
    assert argv[:2] == ["run-all", "--case-id"] and "--skip-cache" in argv
    assert argv[argv.index("--keyword") + 1] == "a b" and "--disk-image" not in argv
