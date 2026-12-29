"""exact_build: feed -> L3EXACT1 index + feed.json, from a tiny synthetic feed.

Skips if numpy is absent. Never uses the real feed.
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import pytest

np = pytest.importorskip("numpy")

APP = Path(__file__).resolve().parent.parent / "services" / "resi-proxy" / "app"
SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(SCRIPTS))
import exact_build as EB  # noqa: E402
import exact_index as X   # noqa: E402


def _feed(tmp_path, rows):
    p = tmp_path / "residential_proxies.csv.gz"
    with gzip.open(p, "wt", newline="") as f:
        f.write("ip,last_seen,percent_days_seen,data_sources\n")
        for ip, ls, pct in rows:
            f.write(f"{ip},{ls},{pct},1;2\n")
    return p


def test_build_exact_selection_and_metadata(tmp_path):
    ref = 1_798_000_000
    rows = [
        ("10.0.0.1", ref, 100, ),          # selected (>=83), last seen at ref
        ("10.0.0.2", ref - 3 * 86400, 83),  # selected, 3 days ago
        ("10.0.0.3", ref, 80),              # NOT selected (<83)
        ("8.8.8.8", ref - 86400, 96),       # selected, 1 day ago
    ]
    rows = [(a, b, c) for (a, b, c) in rows]
    feed = _feed(tmp_path, rows)
    out = tmp_path / "alwayson.exact"
    fj = tmp_path / "alwayson.exact.feed.json"
    src = EB.file_sha256(feed)
    meta = EB.build_exact(feed, out, fj, source_sha256=src, source_last_modified="2026-12-26T00:00:00Z")

    assert meta["entry_count"] == 3                 # 3 of 4 pass pct>=83
    assert meta["source_sha256"] == src
    assert meta["min_percent_days_seen"] == 83
    assert out.exists() and (tmp_path / "alwayson.exact.gz").exists()
    assert json.loads(fj.read_text())["index_sha256"] == meta["index_sha256"]

    idx = X.ExactIndex(out)                          # verifies integrity at load
    assert idx.count == 3
    r1 = idx.lookup("10.0.0.1", now=ref)
    assert r1["membership"] == "MATCH" and r1["percent_days_seen"] == 100 and r1["last_seen_days_ago"] == 0
    r2 = idx.lookup("10.0.0.2", now=ref)
    assert r2["last_seen_days_ago"] == 3
    assert idx.lookup("10.0.0.3")["membership"] == "NO"   # below threshold -> absent
    idx.close()


def test_empty_selection_raises(tmp_path):
    feed = _feed(tmp_path, [("10.0.0.3", 1_798_000_000, 50)])
    with pytest.raises(ValueError):
        EB.build_exact(feed, tmp_path / "o.exact", tmp_path / "o.json",
                       source_sha256="00" * 32)


def test_build_exact_lower_floor_residential(tmp_path):
    ref = 1_798_000_000
    rows = [
        ("10.0.0.1", ref, 100),   # always-on
        ("10.0.0.2", ref, 60),    # frequent  -> in >=17, absent from >=83
        ("10.0.0.3", ref, 30),    # occasional-> in >=17, absent from >=83
        ("10.0.0.4", ref, 10),    # rare      -> below the 17 floor, absent from both
    ]
    feed = _feed(tmp_path, rows)
    out = tmp_path / "residential.exact"
    meta = EB.build_exact(feed, out, tmp_path / "residential.exact.feed.json",
                          source_sha256="00" * 32, min_pct=17)
    assert meta["entry_count"] == 3                   # 100, 60, 30 pass; 10 does not
    assert meta["min_percent_days_seen"] == 17
    assert meta["min_observed_days"] == 5             # round(17 * 30 / 100)

    idx = X.ExactIndex(out)
    assert idx.lookup("10.0.0.2", now=ref)["percent_days_seen"] == 60   # frequent, present
    assert idx.lookup("10.0.0.3", now=ref)["percent_days_seen"] == 30   # occasional, present
    assert idx.lookup("10.0.0.4", now=ref)["membership"] == "NO"        # below the floor
    idx.close()
