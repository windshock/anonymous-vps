"""L3EXACT1 exact IPv4 index: round-trip, strict parsing (R1), load-time integrity
and structural validation (R2), last-seen aging (R4), builder validation (R6), and
the section 4.4 edge cases.

Build uses numpy; the reader is stdlib-only. Skips if numpy is absent (CI/cluster
have it). Uses small synthetic sets — never the real feed.
"""
from __future__ import annotations

import hashlib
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
            min_days=kw.pop("min_days", 25), generated_at=kw.pop("generated_at", 1), **kw)
    return out


def _i(s):
    v, st = X.parse_ipv4(s)
    assert st == "OK", s
    return v


def test_membership_exact(tmp_path):
    members = [_i(s) for s in ("0.0.0.0", "1.2.3.4", "1.2.255.255", "8.8.8.8", "255.255.255.255")]
    idx = X.ExactIndex(_build(tmp_path, members))
    assert idx.count == 5
    for v in members:
        assert idx.contains_int(v) and idx.lookup(X.int_to_ip(v))["membership"] == "MATCH"
    for s in ("1.2.3.5", "9.9.9.9", "0.0.0.1"):
        assert not idx.contains(s) and idx.lookup(s)["membership"] == "NO"
    idx.close()


def test_r1_strict_ipv4(tmp_path):
    idx = X.ExactIndex(_build(tmp_path, [_i("127.0.0.1")]))
    # shorthand / malformed -> INVALID (not silently expanded, not NO)
    for bad in ("127.1", "0", "1.2.3", "01.2.3.4", "256.0.0.1", "1.2.3.4.5", "", "not-ip", "1.2.3.-1"):
        assert idx.lookup(bad)["membership"] == "INVALID", bad
        assert not idx.contains(bad)
    # IPv6 -> UNSUPPORTED
    assert idx.lookup("2001:db8::1")["membership"] == "UNSUPPORTED"
    assert idx.lookup("::1")["membership"] == "UNSUPPORTED"
    # int API validates range
    assert not idx.contains_int(-1) and not idx.contains_int(2**32)
    idx.close()


def test_edge_prefixes_and_suffixes(tmp_path):
    members = [0x00000000, 0x0000FFFF, 0xFFFF0000, 0xFFFFFFFF, 0x12340000, 0x1234FFFF]
    idx = X.ExactIndex(_build(tmp_path, members))
    for v in members:
        assert idx.contains_int(v)
    assert not idx.contains_int(0x12350000) and not idx.contains_int(0x00000001)
    idx.close()


def test_full_slash16(tmp_path):
    members = [(0x0A0A << 16) | s for s in range(65536)]
    idx = X.ExactIndex(_build(tmp_path, members))
    assert idx.count == 65536
    assert idx.contains_int(0x0A0A0000) and idx.contains_int(0x0A0AFFFF) and not idx.contains_int(0x0A0B0000)
    idx.close()


def test_r4_metadata_and_aging(tmp_path):
    ips = np.array([0x01020304, 0x05060708, 0x090A0B0C], dtype=np.uint32)
    o = np.argsort(ips); ips = ips[o]
    pct = np.array([83, 96, 100], dtype=np.uint8)[o]
    dga = np.array([5, 1, 0], dtype=np.uint8)[o]
    ref = 1_798_275_862
    out = tmp_path / "m.l3exact"
    X.build(ips, out, min_days=25, generated_at=ref, reference_at=ref, src_sha256=b"\xab" * 32,
            percent=pct, days_ago=dga)
    idx = X.ExactIndex(out)
    assert idx.has_meta and idx.reference_at == ref and idx.window_days == 30
    ip1 = X.int_to_ip(int(ips[1]))
    r0 = idx.lookup(ip1, now=ref)                 # at reference: stored age
    r3 = idx.lookup(ip1, now=ref + 3 * 86400)     # 3 days later: aged +3
    assert r0["last_seen_days_ago"] == int(dga[1])
    assert r3["last_seen_days_ago"] == int(dga[1]) + 3
    assert r0["percent_days_seen"] == int(pct[1]) and r0["observed_days"] == round(int(pct[1]) * 30 / 100)
    assert "percent_days_seen" not in idx.lookup("9.9.9.9")
    idx.close()


def test_r6_builder_validation(tmp_path):
    out = tmp_path / "bad.l3exact"
    with pytest.raises(ValueError):                 # unsorted
        X.build(np.array([5, 1, 9], dtype=np.uint32), out, min_days=25, generated_at=1)
    with pytest.raises(ValueError):                 # duplicates
        X.build(np.array([1, 1, 2], dtype=np.uint32), out, min_days=25, generated_at=1)
    ips = np.array([1, 2, 3], dtype=np.uint32)
    with pytest.raises(ValueError):                 # only one of percent/days_ago
        X.build(ips, out, min_days=25, generated_at=1, percent=np.array([1, 2, 3], dtype=np.uint8))
    with pytest.raises(ValueError):                 # percent out of range
        X.build(ips, out, min_days=25, generated_at=1,
                percent=np.array([0, 50, 101], dtype=np.int16), days_ago=np.array([0, 0, 0], dtype=np.uint8))
    with pytest.raises(ValueError):                 # days_ago out of range
        X.build(ips, out, min_days=25, generated_at=1,
                percent=np.array([0, 50, 100], dtype=np.uint8), days_ago=np.array([0, 0, 300], dtype=np.int16))
    with pytest.raises(ValueError):                 # metadata length mismatch
        X.build(ips, out, min_days=25, generated_at=1,
                percent=np.array([1, 2], dtype=np.uint8), days_ago=np.array([1, 2], dtype=np.uint8))


def test_empty_and_invalid(tmp_path):
    idx = X.ExactIndex(_build(tmp_path, []))
    assert idx.count == 0 and not idx.contains("1.2.3.4") and idx.verify()
    idx.close()


def test_r2_load_time_integrity(tmp_path):
    out = _build(tmp_path, [0x01020304, 0x05060708])
    data = bytearray(out.read_bytes())

    # truncated -> refused at open
    (tmp_path / "t").write_bytes(bytes(data[:40]))
    with pytest.raises(ValueError):
        X.ExactIndex(tmp_path / "t")

    # version mismatch -> refused
    v = bytearray(data); v[8:10] = struct.pack("<H", 99)
    (tmp_path / "v").write_bytes(bytes(v))
    with pytest.raises(ValueError):
        X.ExactIndex(tmp_path / "v")

    # unknown flag bit -> refused
    fl = bytearray(data); fl[10:12] = struct.pack("<H", 0x8000)
    (tmp_path / "fl").write_bytes(bytes(fl))
    with pytest.raises(ValueError):
        X.ExactIndex(tmp_path / "fl")

    # body corruption -> sha fails -> refused at open (not activated); verify=False exposes it
    c = bytearray(data); c[X.HEADER.size + 400] ^= 0xFF
    (tmp_path / "c").write_bytes(bytes(c))
    with pytest.raises(ValueError):
        X.ExactIndex(tmp_path / "c")
    idx = X.ExactIndex(tmp_path / "c", verify=False)
    assert idx.verify() is False
    idx.close()


def test_r2_structural_offset_check_independent_of_sha(tmp_path):
    # Tamper a prefix offset to break monotonicity, then recompute the trailing sha so
    # the file is "validly hashed but malformed" -> the structural check must still reject.
    out = _build(tmp_path, [0x01020304, 0x05060708])
    data = bytearray(out.read_bytes())
    # last prefix offset (index 65536) lives at HEADER + 65536*4; set it wrong (not == count)
    pos = X.HEADER.size + 65536 * 4
    struct.pack_into("<I", data, pos, 999)
    body = bytes(data[:-X.SHA])
    data[-X.SHA:] = hashlib.sha256(body).digest()
    bad = tmp_path / "offbad"
    bad.write_bytes(bytes(data))
    with pytest.raises(ValueError):
        X.ExactIndex(bad)
