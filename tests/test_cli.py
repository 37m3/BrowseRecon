from browserecon.cli import main


def test_cli_full_offline_run(tmp_path, source_tree, capsys):
    cases = tmp_path / "cases"
    rc = main(["run-all", "--case-id", "CLI-1", "--examiner", "Student", "--case-dir", str(cases),
               "--source-root", str(source_tree)])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert (cases / "CLI-1" / "report" / "report.html").exists()
    assert "History (URLs)" in out
    assert main(["verify", "--case", str(cases / "CLI-1")]) == 0


def test_cli_missing_case(tmp_path, capsys):
    assert main(["verify", "--case", str(tmp_path / "nope")]) == 2
