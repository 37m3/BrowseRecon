"""browserecon image: built-in raw (dd-style) imager."""
import builtins
import hashlib
import json
import os

import pytest

from browserecon import imaging
from browserecon.cli import main
from browserecon.custody import read_entries


def _source(tmp_path, size=3 * 1024 * 1024 + 512 * 7):
    src = tmp_path / "disk.img"
    data = os.urandom(size)
    src.write_bytes(data)
    return src, data


def test_raw_image_hashes_and_sidecar(case, tmp_path):
    src, data = _source(tmp_path)
    out = tmp_path / "images" / "disk.raw"
    res = imaging.acquire_image(case, str(src), out, description="exhibit 1")
    assert out.read_bytes() == data
    assert res["sha256"] == hashlib.sha256(data).hexdigest() == res["verify_sha256"]
    assert res["md5"] == hashlib.md5(data).hexdigest()
    assert res["verified"] and res["bad_sectors"] == [] and res["bytes"] == len(data)
    assert json.loads((tmp_path / "images" / "disk.raw.json").read_text())["sha256"] == res["sha256"]
    assert (case.out("disk") / "image_acquisition.json").exists()
    actions = [e["action"] for e in read_entries(case.custody.path)]
    assert "image.start" in actions and "image.done" in actions


def test_refuses_overwrite_and_same_file(case, tmp_path):
    src, _ = _source(tmp_path, 4096)
    with pytest.raises(imaging.ImagingError):
        imaging.acquire_image(case, str(src), src)
    out = tmp_path / "exists.raw"
    out.write_bytes(b"keep")
    with pytest.raises(imaging.ImagingError):
        imaging.acquire_image(case, str(src), out)
    assert out.read_bytes() == b"keep"


def test_bad_sectors_zero_filled(tmp_path, monkeypatch):
    src, data = _source(tmp_path, 512 * 16)
    real_open = builtins.open

    class Flaky:
        def __init__(self, f):
            self.f, self.pos = f, 0
        def seek(self, p):
            self.pos = p; return self.f.seek(p)
        def read(self, n):
            if self.pos <= 512 * 5 < self.pos + n:      # sector 5 is unreadable
                raise OSError(23, "CRC error")
            return self.f.read(n)
        def __enter__(self):
            return self
        def __exit__(self, *a):
            self.f.close()

    def fake_open(path, mode="r", *a, **k):
        f = real_open(path, mode, *a, **k)
        return Flaky(f) if str(path) == str(src) else f

    monkeypatch.setattr(builtins, "open", fake_open)
    out = tmp_path / "out.raw"
    res = imaging.image_raw(str(src), out, len(data), chunk=512 * 8)
    monkeypatch.setattr(builtins, "open", real_open)
    got = out.read_bytes()
    assert res["bad_sectors"] == [[5, 1]]
    assert got[512 * 5:512 * 6] == b"\0" * 512
    assert got[:512 * 5] == data[:512 * 5] and got[512 * 6:] == data[512 * 6:]


def test_normalise_source_windows(monkeypatch):
    monkeypatch.setattr(imaging.os, "name", "nt")
    assert imaging.normalise_source("c:") == "\\\\.\\C:"
    assert imaging.normalise_source("E") == "\\\\.\\E:"
    assert imaging.normalise_source("1") == "\\\\.\\PhysicalDrive1"
    assert imaging.normalise_source("PhysicalDrive2") == "\\\\.\\PhysicalDrive2"
    assert imaging.normalise_source("C:\\evidence\\x.vhd") == "C:\\evidence\\x.vhd"


def test_cli_image(case, tmp_path, capsys):
    src, data = _source(tmp_path, 1024 * 1024)
    out = tmp_path / "cli.raw"
    assert main(["image", "--case", str(case.root), "--source", str(src), "--out", str(out)]) == 0
    text = capsys.readouterr().out
    assert hashlib.sha256(data).hexdigest() in text and "verified: yes" in text
    assert main(["image", "--case", str(case.root), "--source", str(src), "--out", str(out)]) == 3


def test_image_in_report_and_export(case, tmp_path):
    from browserecon.export import export_case
    from browserecon.report.render import render
    src, _ = _source(tmp_path, 8192)
    res = imaging.acquire_image(case, str(src), tmp_path / "r.raw")
    html = open(render(case), encoding="utf-8").read()
    assert "Image acquisition" in html and res["sha256"] in html and "Re-hash matches" in html
    from openpyxl import load_workbook
    wb = load_workbook(export_case(case, ("xlsx",))["files"]["xlsx"]["path"])
    assert "Disk image acquisition" in wb.sheetnames
