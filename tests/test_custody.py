import json

from browserecon.custody import CustodyLog, verify_chain, read_entries


def test_chain_valid_and_env_recorded(case):
    case.custody.log("x.one", details={"a": 1})
    ok, problems = verify_chain(case.custody_path)
    assert ok, problems
    first = read_entries(case.custody_path)[0]
    assert first["action"] == "case.init"
    assert first["examiner"] == "Test Examiner"
    assert first["utc"].endswith("Z")
    assert "python" in first["env"] and "dependencies" in first["env"]


def test_tamper_detected(tmp_path):
    log = CustodyLog(tmp_path / "c.jsonl", "C1", "E")
    for i in range(3):
        log.log("step", details={"i": i})
    lines = (tmp_path / "c.jsonl").read_text().splitlines()
    rec = json.loads(lines[1]); rec["details"]["i"] = 99
    lines[1] = json.dumps(rec, sort_keys=True)
    (tmp_path / "c.jsonl").write_text("\n".join(lines) + "\n")
    ok, problems = verify_chain(tmp_path / "c.jsonl")
    assert not ok and any("modified" in p for p in problems)


def test_deleted_line_detected(tmp_path):
    log = CustodyLog(tmp_path / "c.jsonl", "C1", "E")
    for i in range(3):
        log.log("step", details={"i": i})
    lines = (tmp_path / "c.jsonl").read_text().splitlines()
    del lines[1]
    (tmp_path / "c.jsonl").write_text("\n".join(lines) + "\n")
    ok, problems = verify_chain(tmp_path / "c.jsonl")
    assert not ok


def test_append_only_keeps_history(tmp_path):
    log = CustodyLog(tmp_path / "c.jsonl", "C1", "E")
    log.log("a"); log.log("b")
    log2 = CustodyLog(tmp_path / "c.jsonl", "C1", "E2")
    e = log2.log("c")
    assert e["seq"] == 3 and len(read_entries(tmp_path / "c.jsonl")) == 3
