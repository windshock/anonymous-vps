#!/usr/bin/env python3
"""Reproduce the residential-proxy membership-structure comparison
(docs/intel/exact-ipv4-index-eval.md): size, build time, load + integrity time,
single-call latency (p50/p95/p99), scalar throughput, measured false positives, and
per-method resident memory (measured in an isolated child process).

Scope: this measures **sorted-unique-set -> structure -> lookup**. The full
feed->artifact pipeline (parse + select + sort of the 1.69 GB feed) is a separate,
one-time step (~minutes in-cluster; see analysis.py) and is NOT part of these numbers.

Default runs on a synthetic set so results are reproducible without the private feed:
    python scripts/exact_index_bench.py                     # synthetic
    python scripts/exact_index_bench.py --ips selected_u32.bin   # real sorted-unique uint32

Needs numpy. Env (python, platform, seed, N) is printed for reproducibility.
"""
from __future__ import annotations

import argparse
import gzip
import os
import platform
import socket
import statistics as st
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

SEED = 1227
LAT_SAMPLE = 50_000


def ip_str(v):
    return socket.inet_ntoa(struct.pack("!I", int(v)))


def gz(b):
    return len(gzip.compress(bytes(b), 9))


def rss_divisor():
    # ru_maxrss: bytes on macOS, kilobytes on Linux
    return 1 if sys.platform == "darwin" else 1024


def child_rss(load_and_probe):
    """Run load_and_probe() in a forked child; return its peak RSS in MiB."""
    if not hasattr(os, "fork"):
        return float("nan")
    pid = os.fork()
    if pid == 0:
        try:
            load_and_probe()
        finally:
            os._exit(0)
    _, _status, ru = os.wait4(pid, 0)
    return ru.ru_maxrss / rss_divisor() / (1024 * 1024)


def percentiles(ns):
    ns.sort()
    return ns[len(ns) // 2], ns[int(len(ns) * 0.95)], ns[int(len(ns) * 0.99)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ips", type=Path, help="sorted-unique uint32 LE file; default synthetic")
    ap.add_argument("--n", type=int, default=5_270_115)
    ap.add_argument("--negatives", type=int, default=200_000)
    args = ap.parse_args()
    rng = np.random.default_rng(SEED)

    if args.ips:
        ips = np.unique(np.fromfile(args.ips, dtype=np.uint32))
    else:
        ips = np.unique(rng.integers(0, 2**32, int(args.n * 1.05), dtype=np.uint64).astype(np.uint32))[:args.n]
    N = int(ips.size)
    pct = rng.integers(83, 101, N).astype(np.uint8)
    days_ago = rng.integers(0, 7, N).astype(np.uint8)

    neg = []
    while len(neg) < args.negatives:
        c = rng.integers(0, 2**32, args.negatives * 2, dtype=np.uint64).astype(np.uint32)
        k = np.searchsorted(ips, c)
        neg.extend(c[~((k < N) & (ips[np.clip(k, 0, N - 1)] == c))].tolist())
    neg = np.array(neg[:args.negatives], dtype=np.uint32)
    lat_q = np.concatenate([ips[rng.integers(0, N, LAT_SAMPLE // 2)], neg[:LAT_SAMPLE // 2]])
    rng.shuffle(lat_q)
    lat_q = lat_q.tolist()

    print(f"env: python {platform.python_version()} {platform.machine()} {sys.platform} | "
          f"seed {SEED} | N {N:,} | negatives {len(neg):,} | source {'real' if args.ips else 'synthetic'}")
    print(f"{'method':20}{'raw':>12}{'gzip':>12}{'build_s':>9}{'load_ms':>9}"
          f"{'p50ns':>8}{'p95ns':>8}{'p99ns':>9}{'Mlook/s':>9}{'rss_MiB':>9}{'FP':>10}")

    tmp = Path(tempfile.mkdtemp())

    def safe(label):
        return label.replace("/", "_").replace(" ", "_").replace("%", "pct")

    def bloom_variant(label, fpr):
        m, k = BL.params(N, fpr)
        bits = bytearray(m // 8)
        t = time.perf_counter()
        for v in ips.tolist():
            for idx in BL.hash_indices(ip_str(v), k, m):
                bits[idx >> 3] |= 1 << (idx & 7)
        bt = time.perf_counter() - t
        blob = BL.HEADER.pack(BL.MAGIC, m, k, N, 25) + bytes(bits)
        p = tmp / f"{safe(label)}.bloom"
        p.write_bytes(blob)
        t = time.perf_counter(); data = p.read_bytes(); load_ms = (time.perf_counter() - t) * 1000

        def look(v):
            d = __import__("hashlib").blake2b(ip_str(v).encode(), digest_size=16).digest()
            a, b = struct.unpack("<QQ", d)
            return all(bits[((a + i * (b | 1)) % m) >> 3] & (1 << (((a + i * (b | 1)) % m) & 7)) for i in range(k))
        lat = []
        for v in lat_q:
            s = time.perf_counter_ns(); look(v); lat.append(time.perf_counter_ns() - s)
        p50, p95, p99 = percentiles(lat)
        t = time.perf_counter()
        for v in lat_q:
            look(v)
        thr = len(lat_q) / (time.perf_counter() - t) / 1e6
        fp = sum(look(v) for v in neg.tolist()) / len(neg) * 100
        rss = child_rss(lambda: (p.read_bytes(), [look(v) for v in lat_q[:2000]]))
        print(f"{label:20}{len(blob):>12,}{gz(blob):>12,}{bt:>9.2f}{load_ms:>9.1f}"
              f"{p50:>8}{p95:>8}{p99:>9}{thr:>9.2f}{rss:>9.1f}{fp:>9.3f}%")

    bloom_variant("A Bloom 1%", 0.01)
    bloom_variant("B Bloom 0.1%", 0.001)
    bloom_variant("Bloom 0.01%", 0.0001)

    # exact family: C uint32, D /16+uint32, E /16+uint16 (L3EXACT1), E+meta (L3EXACTM1)
    pref = (ips >> 16).astype(np.uint32)
    off = np.zeros(65537, "<u4"); off[1:] = np.cumsum(np.bincount(pref, minlength=65536)).astype(np.uint32)
    suf = (ips & 0xFFFF).astype("<u2")

    def exact_like(label, blob, scalar):
        p = tmp / f"{safe(label)}.bin"; p.write_bytes(blob)
        t = time.perf_counter(); data = p.read_bytes(); load_ms = (time.perf_counter() - t) * 1000
        lat = []
        for v in lat_q:
            s = time.perf_counter_ns(); scalar(v, data); lat.append(time.perf_counter_ns() - s)
        p50, p95, p99 = percentiles(lat)
        t = time.perf_counter()
        for v in lat_q:
            scalar(v, data)
        thr = len(lat_q) / (time.perf_counter() - t) / 1e6
        fp = sum(scalar(v, data) for v in neg.tolist()) / len(neg) * 100
        rss = child_rss(lambda: (p.read_bytes(), [scalar(v, p.read_bytes()) for v in lat_q[:200]]))
        return len(blob), gz(blob), load_ms, p50, p95, p99, thr, fp, rss

    def c_scalar(v, data):
        a = np.frombuffer(data, dtype=np.uint32, offset=12)
        i = int(np.searchsorted(a, v)); return i < len(a) and int(a[i]) == v

    def de_scalar_u32(v, data):
        o = struct.unpack_from("<I", data, 12 + (v >> 16) * 4)[0]
        hi = struct.unpack_from("<I", data, 12 + ((v >> 16) + 1) * 4)[0]
        base = 12 + 65537 * 4
        lo = o
        while lo < hi:
            m = (lo + hi) >> 1
            if struct.unpack_from("<I", data, base + m * 4)[0] < v: lo = m + 1
            else: hi = m
        return lo < struct.unpack_from("<I", data, 12 + ((v >> 16) + 1) * 4)[0] and struct.unpack_from("<I", data, base + lo * 4)[0] == v

    t = time.perf_counter(); c_blob = struct.pack("<8sI", b"L3U32\0\0\0", N) + ips.tobytes(); c_bt = time.perf_counter() - t
    t = time.perf_counter(); d_blob = struct.pack("<8sI", b"L3D32\0\0\0", N) + off.tobytes() + ips.tobytes(); d_bt = time.perf_counter() - t

    for label, blob, bt, sc in [("C sorted uint32", c_blob, c_bt, c_scalar),
                                ("D /16+uint32", d_blob, d_bt, de_scalar_u32)]:
        r = exact_like(label, blob, sc)
        print(f"{label:20}{r[0]:>12,}{r[1]:>12,}{bt:>9.3f}{r[2]:>9.1f}{r[3]:>8}{r[4]:>8}{r[5]:>9}{r[6]:>9.2f}{r[8]:>9.1f}{r[7]:>9.3f}%")

    # E and E+meta via the real L3EXACT1 module (includes integrity verify at load)
    for label, meta in [("E /16+u16 L3EXACT1", False), ("E+meta L3EXACTM1", True)]:
        out = tmp / f"{safe(label)}.l3exact"
        t = time.perf_counter()
        if meta:
            X.build(ips, out, min_days=25, generated_at=0, reference_at=0, percent=pct, days_ago=days_ago)
        else:
            X.build(ips, out, min_days=25, generated_at=0)
        bt = time.perf_counter() - t
        blob = out.read_bytes()
        t = time.perf_counter(); idx = X.ExactIndex(out); load_ms = (time.perf_counter() - t) * 1000  # incl integrity
        lat = []
        for v in lat_q:
            s = time.perf_counter_ns(); idx.contains_int(v); lat.append(time.perf_counter_ns() - s)
        p50, p95, p99 = percentiles(lat)
        t = time.perf_counter()
        for v in lat_q:
            idx.contains_int(v)
        thr = len(lat_q) / (time.perf_counter() - t) / 1e6
        fp = sum(idx.contains_int(v) for v in neg.tolist()) / len(neg) * 100
        idx.close()
        rss = child_rss(lambda: (X.ExactIndex(out).contains_int(lat_q[0])))
        print(f"{label:20}{len(blob):>12,}{gz(blob):>12,}{bt:>9.3f}{load_ms:>9.1f}"
              f"{p50:>8}{p95:>8}{p99:>9}{thr:>9.2f}{rss:>9.1f}{fp:>9.3f}%")

    # parse cost, reported separately (excluded from lookup above)
    strs = [ip_str(v) for v in ips[:50_000]]
    t = time.perf_counter()
    for s in strs:
        struct.unpack("!I", socket.inet_aton(s))
    print(f"\nIPv4 string->int parse (separate): {(len(strs)/(time.perf_counter()-t))/1e6:.2f} Mparse/s")
    print("note: load_ms for E/E+meta INCLUDES full sha256 integrity verification at open.")
    import shutil
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
