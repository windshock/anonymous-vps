#!/usr/bin/env python3
"""Build the exact IPv4 index (L3EXACT1 metadata profile) from the Layer3 feed, to be
published alongside the Bloom from the SAME feed snapshot and SAME source_sha256.

Selection is canonical `percent_days_seen >= MIN_PCT` (83), identical to bloom.py, so the
Bloom and the exact index describe the same set. numpy is required for the build (the
reader and the public CLI are stdlib-only). Writes are atomic (temp + rename).
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import socket
import struct
import sys
import time
from array import array
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import exact_index as X  # noqa: E402

MIN_PCT = int(os.environ.get("MIN_DAYS", "83"))     # percent_days_seen >= 83 (canonical always-on)
WINDOW = 30


def _observed_days(min_pct: int) -> int:
    """Header min_days annotation: the percent floor expressed in feed-days over WINDOW
    (83% -> 25, 17% -> 5). Purely informational; selection is on percent_days_seen."""
    return round(min_pct * WINDOW / 100)


MIN_OBSERVED_DAYS = _observed_days(MIN_PCT)          # 25, kept for importers


def _ip4(s: str):
    try:
        return struct.unpack("!I", socket.inet_aton(s))[0]
    except OSError:
        return None


def _iso(epoch: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_exact(feed: Path, out: Path, feedjson: Path, *, source_sha256: str,
                source_last_modified: str = "", generated_at: int | None = None,
                min_pct: int = MIN_PCT) -> dict:
    """Stream the feed, select pct>=min_pct, and write out (L3EXACT1 metadata profile),
    out.gz, and feedjson. Returns the feed.json metadata dict. min_pct defaults to the
    canonical always-on floor (83); pass a lower floor (e.g. 17) to build the wider
    residential index — the per-IP percent_days_seen metadata lets a reader label bands."""
    import numpy as np

    min_observed = _observed_days(min_pct)

    sel_ip = array("I")
    sel_pct = array("B")
    sel_last = array("I")
    opener = gzip.open if feed.suffix == ".gz" else open
    with opener(feed, "rt", errors="replace") as f:
        f.readline()                                 # header
        for line in f:
            p = line.rstrip("\n").split(",", 3)
            if len(p) < 4:
                continue
            v = _ip4(p[0])
            if v is None:
                continue
            try:
                pct = int(float(p[2]))
            except ValueError:
                continue
            if pct < min_pct:
                continue
            try:
                ls = int(float(p[1])) & 0xFFFFFFFF
            except ValueError:
                ls = 0
            sel_ip.append(v)
            sel_pct.append(0 if pct < 0 else 255 if pct > 255 else pct)
            sel_last.append(ls)

    ip = np.frombuffer(sel_ip, dtype=np.uint32)
    if ip.size == 0:
        raise ValueError(f"no entries passed selection (percent_days_seen >= {min_pct}); field/format?")
    order = np.argsort(ip, kind="stable")
    ip_s = ip[order]
    # the feed is deduplicated, but dedup defensively so build() never rejects
    if not np.all(np.diff(ip_s.astype(np.int64)) > 0):
        keep = np.concatenate(([True], np.diff(ip_s) > 0))
        order = order[keep]
        ip_s = ip_s[keep]
    pct_s = np.frombuffer(sel_pct, dtype=np.uint8)[order]
    last_s = np.frombuffer(sel_last, dtype=np.uint32)[order]
    ref = int(last_s.max())
    days_ago = np.clip((np.uint32(ref) - last_s) // 86400, 0, 255).astype(np.uint8)
    gen = int(time.time()) if generated_at is None else int(generated_at)

    X.build(ip_s, out, min_days=min_observed, generated_at=gen, reference_at=ref,
            src_sha256=bytes.fromhex(source_sha256), percent=pct_s, days_ago=days_ago,
            window_days=WINDOW)

    raw = out.read_bytes()
    idx_sha = hashlib.sha256(raw).hexdigest()
    gzb = gzip.compress(raw, 9)
    gzp = out.with_suffix(out.suffix + ".gz")
    gztmp = gzp.with_suffix(gzp.suffix + ".tmp")
    gztmp.write_bytes(gzb)
    gztmp.replace(gzp)

    meta = {
        "schema_version": 1, "format": "L3EXACT1", "profile": "L3EXACTM1", "has_metadata": True,
        "source": "Layer3 Intel", "address_family": "IPv4", "entry_count": int(ip_s.size),
        "observation_window_days": WINDOW, "min_percent_days_seen": min_pct,
        "min_observed_days": min_observed,
        "reference_at": _iso(ref), "generated_at": _iso(gen),
        "source_last_modified": source_last_modified or _iso(ref),
        "source_sha256": source_sha256, "index_sha256": idx_sha,
        "compressed_sha256": hashlib.sha256(gzb).hexdigest(),
        "index_bytes": len(raw), "compressed_bytes": len(gzb),
    }
    jtmp = feedjson.with_suffix(feedjson.suffix + ".tmp")
    jtmp.write_text(json.dumps(meta, indent=2) + "\n")
    jtmp.replace(feedjson)
    print(f"exact: {ip_s.size:,} IP -> {out} ({len(raw):,} B, gz {len(gzb):,} B, idx {idx_sha[:12]})")
    return meta
