#!/usr/bin/env python3
"""Reproduce the size / false-positive / build-time comparison of membership
structures for the residential-proxy set (see docs/intel/exact-ipv4-index-eval.md).

By default it runs on a synthetic set so the numbers are reproducible without the
private feed. Point it at the real ground truth with:

    python scripts/exact_index_bench.py --ips /path/to/selected_u32.bin   # sorted unique uint32, little-endian

Needs numpy. Writes nothing persistent except temporary structure files in a temp dir.
"""
from __future__ import annotations

import argparse
import gzip
import socket
import struct
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "services" / "resi-proxy" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import bloom as BL          # noqa: E402
import exact_index as X     # noqa: E402


def synthetic(n, seed=1227):
    rng = np.random.default_rng(seed)
    # ~n unique IPv4s clustered into some /16s, to mimic the real shape
    return np.unique(rng.integers(0, 2**32, size=int(n * 1.05), dtype=np.uint64).astype(np.uint32))[:n]


def gz(b):
    return len(gzip.compress(bytes(b), 9))


def ip_str(v):
    return socket.inet_ntoa(struct.pack("!I", int(v)))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ips", type=Path, help="sorted-unique uint32 LE file; default synthetic")
    ap.add_argument("--n", type=int, default=5_270_115, help="synthetic set size")
    ap.add_argument("--negatives", type=int, default=200_000)
    args = ap.parse_args()

    if args.ips:
        ips = np.fromfile(args.ips, dtype=np.uint32)
    else:
        ips = synthetic(args.n)
    ips = np.unique(ips)
    N = int(ips.size)
    rng = np.random.default_rng(99)
    neg = []
    while len(neg) < args.negatives:
        c = rng.integers(0, 2**32, args.negatives * 2, dtype=np.uint64).astype(np.uint32)
        k = np.searchsorted(ips, c)
        pres = (k < N) & (ips[np.clip(k, 0, N - 1)] == c)
        neg.extend(c[~pres].tolist())
    neg = np.array(neg[:args.negatives], dtype=np.uint32)

    rows = []

    def bloom(fpr, label):
        m, k = BL.params(N, fpr)
        bits = bytearray(m // 8)
        t = time.perf_counter()
        for v in ips.tolist():
            for idx in BL.hash_indices(ip_str(v), k, m):
                bits[idx >> 3] |= 1 << (idx & 7)
        bt = time.perf_counter() - t
        blob = BL.HEADER.pack(BL.MAGIC, m, k, N, 25) + bytes(bits)
        fp = sum(1 for v in neg.tolist()
                 if all((bits[i >> 3] >> (i & 7)) & 1 for i in BL.hash_indices(ip_str(v), k, m)))
        rows.append((label, len(blob), gz(blob), round(bt, 2), "no", f"{fp/len(neg)*100:.3f}%"))

    bloom(0.01, "A Bloom 1%")
    bloom(0.001, "B Bloom 0.1%")

    # C sorted uint32
    t = time.perf_counter()
    c = struct.pack("<8sI", b"L3U32\0\0\0", N) + ips.tobytes()
    rows.append(("C sorted uint32", len(c), gz(c), round(time.perf_counter() - t, 3), "yes", "0%"))

    # E (L3EXACT1) via the real module
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "e.l3exact"
        t = time.perf_counter()
        X.build(ips, out, min_days=25, generated_at=0)
        et = time.perf_counter() - t
        blob = out.read_bytes()
        idx = X.ExactIndex(out)
        fp = sum(1 for v in neg.tolist() if idx.contains(int(v)))
        mem = all(idx.contains(int(v)) for v in ips[rng.integers(0, N, min(N, 50000))].tolist())
        idx.close()
        rows.append(("E /16+u16 L3EXACT1", len(blob), gz(blob), round(et, 3),
                     "yes" if (mem and fp == 0) else "FAIL", f"{fp}/{len(neg)}"))

    print(f"N={N:,}  negatives={len(neg):,}  source={'real' if args.ips else 'synthetic'}")
    print(f"{'method':20}{'raw':>12}{'gzip':>12}{'build_s':>9}{'exact':>7}{'FP':>12}")
    for r in rows:
        print(f"{r[0]:20}{r[1]:>12,}{r[2]:>12,}{r[3]:>9}{r[4]:>7}{r[5]:>12}")


if __name__ == "__main__":
    main()
