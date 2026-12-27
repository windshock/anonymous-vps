"""resi-proxy lookup server: lossless compact load + binary-search lookup.

Uses a tiny synthetic feed (the real feed is 1.69 GB on the cluster). Skips when
numpy is not installed locally; CI / the cluster image has numpy.
"""
from __future__ import annotations

import gzip
import sys
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

APP = Path(__file__).resolve().parent.parent / "services" / "resi-proxy" / "app"
sys.path.insert(0, str(APP))
import server  # noqa: E402


def _write_feed(tmp_path, rows) -> Path:
    p = tmp_path / "feed.csv.gz"
    with gzip.open(p, "wt", newline="") as f:
        f.write("ip,last_seen,percent_days_seen,data_sources\n")
        for ip, ls, pct, ds in rows:
            f.write(f"{ip},{ls},{pct},{ds}\n")
    return p


def _orig_index(ds, ip):
    i = int(np.searchsorted(ds.ips, np.uint32(server._ip_to_int(ip))))
    return int(ds.order[i])


def test_lookup_roundtrip_all_fields(tmp_path):
    rows = [
        ("10.0.0.5", 1798275800, 100, "252;329;90"),
        ("10.0.0.1", 1798275862, 86, "177;12"),
        ("8.8.8.8", 1798275805, 90, "24;23;322;24"),   # duplicate + order preserved
        ("192.168.1.1", 1798275799, 100, ""),          # empty data_sources
        ("1.2.3.4", 1798341400, 55, "999"),            # range 65601 -> uint32 offset path
    ]
    ds = server.load_dataset(_write_feed(tmp_path, rows), tmp_path / "nomap.csv")

    assert ds.count == len(rows)
    assert ds.last_seen.dtype == np.uint32                       # range > 65535
    assert list(ds.ips) == sorted(server._ip_to_int(r[0]) for r in rows)
    for ip, ls, pct, dsf in rows:
        r = ds.lookup(ip)
        assert r["is_residential_proxy"] is True
        assert r["last_seen"] == ls                              # lossless
        assert r["percent_days_seen"] == pct
        assert r["providers"] == [t for t in dsf.split(";") if t]
    assert ds.lookup("203.0.113.77")["is_residential_proxy"] is False
    assert ds.lookup("999.0.0.1")["error"] == "invalid_ip"


def test_uint16_offset_path_when_range_small(tmp_path):
    rows = [("10.0.0.1", 1798275799, 10, "1"), ("10.0.0.2", 1798275999, 20, "2;3")]
    ds = server.load_dataset(_write_feed(tmp_path, rows), tmp_path / "nomap.csv")
    assert ds.last_seen.dtype == np.uint16                       # range 200 fits uint16
    assert ds.lookup("10.0.0.2")["last_seen"] == 1798275999
    assert ds.lookup("10.0.0.1")["last_seen"] == 1798275799


def test_provider_map_maps_numbers_to_names(tmp_path):
    feed = _write_feed(tmp_path, [("10.0.0.1", 1798275800, 100, "252;329")])
    pm = tmp_path / "pm.csv"
    pm.write_text("provider_number,provider_name\n252,Acme\n329,Globex\n")
    ds = server.load_dataset(feed, pm)
    assert ds.lookup("10.0.0.1")["providers"] == ["Acme", "Globex"]
    assert ds.numbers(_orig_index(ds, "10.0.0.1")) == ["252", "329"]   # raw numbers preserved


def test_empty_feed(tmp_path):
    ds = server.load_dataset(_write_feed(tmp_path, []), tmp_path / "nomap.csv")
    assert ds.count == 0
    assert ds.lookup("10.0.0.1")["is_residential_proxy"] is False
