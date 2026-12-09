from datetime import datetime, timezone

from browserecon.hashing import sha256_file, try_sha256
from browserecon.timeutil import datetime_to_webkit, webkit_to_datetime, iso


def test_sha256_known_value(tmp_path):
    p = tmp_path / "a.txt"
    p.write_bytes(b"abc")
    assert sha256_file(p) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_try_sha256_missing(tmp_path):
    h, err = try_sha256(tmp_path / "nope")
    assert h is None and "FileNotFoundError" in err


def test_webkit_roundtrip():
    dt = datetime(2026, 12, 9, 17, 46, 51, 123000, tzinfo=timezone.utc)
    assert webkit_to_datetime(datetime_to_webkit(dt)) == dt
    assert webkit_to_datetime(13_000_000_000_000_000).year == 2012
    assert webkit_to_datetime(0) is None


def test_iso_is_utc_z():
    assert iso(datetime(2026, 1, 1, tzinfo=timezone.utc)) == "2026-01-01T00:00:00.000Z"
