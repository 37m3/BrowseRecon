import struct

from browserecon.counting import BLOCKFILE_MAGIC, count_cache


def test_blockfile_cache_uses_index_header(tmp_path):
    d = tmp_path / "Cache_Data"
    d.mkdir()
    (d / "index").write_bytes(struct.pack("<IIi", BLOCKFILE_MAGIC, 0x30000, 91) + b"\x00" * 64)
    for n in range(4):
        (d / f"data_{n}").write_bytes(b"\x00" * 32)
    for n in range(3):
        (d / f"f_{n:06x}").write_bytes(b"body")
    count, extra = count_cache(d)
    assert count == 91
    assert extra == {"blockfile": 1, "external_f_files": 3, "files": 8}


def test_simple_cache_counts_entry_files_only(tmp_path):
    d = tmp_path / "Cache_Data"
    (d / "index-dir").mkdir(parents=True)
    (d / "index").write_bytes(b"\x00" * 16)
    (d / "index-dir" / "the-real-index").write_bytes(b"\x00" * 16)
    for h in ("0123456789abcdef", "fedcba9876543210"):
        (d / f"{h}_0").write_bytes(b"entry")
    (d / "0123456789abcdef_s").write_bytes(b"sparse")
    count, extra = count_cache(d)
    assert count == 2
    assert extra["simple_cache"] == 1
