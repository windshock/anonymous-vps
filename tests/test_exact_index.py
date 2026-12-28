"""L3EXACT1 exact IPv4 index: round-trip, metadata, edge cases (section 4.4).

Build uses numpy; the reader is stdlib-only. Skips if numpy is absent (CI/cluster
have it). Uses small synthetic sets — never the real feed.
"""
from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import exact_index as X  # noqa: E402


def _build(tmp_path, ips, **kw):
    out = tmp_path / "x.l3exact"
    X.build(np.array(sorted(set(ips)), dtype=np.uint32), out,
            min_days=kw.pop("min_days", 25), generated_at=kw.pop("generated_at", 1),
            **kw)
    return out


def test_membership_exact(tmp_path):
    members = [X.ip_to_int(s) for s in ("0.0.0.0", "1.2.3.4", "1.2.255.255",
                                        "8.8.8.8", "255.255.255.255")]
    idx = X.ExactIndex(_build(tmp_path, members))
    assert idx.count == 5
    for v in members:
        assert idx.contains(v) and idx.lookup(X.int_to_ip(v))["membership"] == "MATCH"
    for s in ("1.2.3.5", "9.9.9.9", "254.0.0.0", "0.0.0.1"):
        assert not idx.contains(s)
        assert idx.lookup(s)["membership"] == "NO"
    assert idx.verify()
    idx.close()


def test_edge_prefixes_and_suffixes(tmp_path):
    # suffix 0 and 65535, first prefix (0.0) and last prefix (255.255), a gap prefix
    members = [0x00000000, 0x0000FFFF, 0xFFFF0000, 0xFFFFFFFF, 0x12340000, 0x1234FFFF]
    idx = X.ExactIndex(_build(tmp_path, members))
    for v in members:
        assert idx.contains(v)
    assert not idx.contains(0x12350000)   # empty prefix 0x1235
    assert not idx.contains(0x00000001)
    idx.close()


def test_full_slash16(tmp_path):
    members = [(0x0A0A << 16) | s for s in range(65536)]   # all of 10.10.0.0/16
    idx = X.ExactIndex(_build(tmp_path, members))
    assert idx.count == 65536
    assert idx.contains(0x0A0A0000) and idx.contains(0x0A0AFFFF) and idx.contains(0x0A0A8000)
    assert not idx.contains(0x0A0B0000)
    idx.close()


def test_metadata(tmp_path):
    ips = np.array([0x01020304, 0x05060708, 0x090A0B0C], dtype=np.uint32)
    order = np.argsort(ips)
    ips = ips[order]
    pct = np.array([83, 96, 100], dtype=np.uint8)[order]
    dga = np.array([5, 1, 0], dtype=np.uint8)[order]
    out = tmp_path / "m.l3exact"
    X.build(ips, out, min_days=25, generated_at=10, reference_at=1798275862,
            src_sha256=b"\xab" * 32, percent=pct, days_ago=dga)
    idx = X.ExactIndex(out)
    assert idx.has_meta and idx.reference_at == 1798275862 and idx.src_sha256 == b"\xab" * 32
    r = idx.lookup(X.int_to_ip(int(ips[1])))
    assert r["membership"] == "MATCH" and r["match_type"] == "exact"
    assert r["percent_days_seen"] == int(pct[1]) and r["last_seen_days_ago"] == int(dga[1])
    assert "percent_days_seen" not in idx.lookup("9.9.9.9")
    assert idx.verify()
    idx.close()


def test_rejects_unsorted_and_duplicates(tmp_path):
    out = tmp_path / "bad.l3exact"
    with pytest.raises(ValueError):
        X.build(np.array([5, 1, 9], dtype=np.uint32), out, min_days=25, generated_at=1)
    with pytest.raises(ValueError):
        X.build(np.array([1, 1, 2], dtype=np.uint32), out, min_days=25, generated_at=1)


def test_empty_set(tmp_path):
    idx = X.ExactIndex(_build(tmp_path, []))
    assert idx.count == 0
    assert not idx.contains("1.2.3.4") and idx.lookup("1.2.3.4")["membership"] == "NO"
    assert idx.verify()
    idx.close()


def test_invalid_input(tmp_path):
    idx = X.ExactIndex(_build(tmp_path, [0x01020304]))
    assert idx.lookup("not-an-ip")["membership"] == "INVALID"
    assert idx.lookup("2001:db8::1")["membership"] == "INVALID"   # IPv6 rejected
    assert not idx.contains("999.1.1.1")
    idx.close()


def test_truncated_and_version_and_corruption(tmp_path):
    out = _build(tmp_path, [0x01020304, 0x05060708])
    data = out.read_bytes()
    # truncated
    t = tmp_path / "trunc.l3exact"
    t.write_bytes(data[:40])
    with pytest.raises(ValueError):
        X.ExactIndex(t)
    # version mismatch (version is bytes 8-9, little-endian u16)
    v = tmp_path / "ver.l3exact"
    v.write_bytes(data[:8] + struct.pack("<H", 99) + data[10:])
    with pytest.raises(ValueError):
        X.ExactIndex(v)
    # corruption: flip a body byte -> verify() fails but file still parses
    c = tmp_path / "corrupt.l3exact"
    b = bytearray(data)
    b[HEADER_OFF := X.HEADER.size + 400] ^= 0xFF
    c.write_bytes(bytes(b))
    idx = X.ExactIndex(c)
    assert idx.verify() is False
    idx.close()
