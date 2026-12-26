#!/usr/bin/env python3
"""Always-on residential-proxy bloom filter (L3BLOOM1 format).

Compacts the multi-GB Layer3 residential-proxy feed to a few-MB membership filter
of the "always-on exit" subset (percent_days_seen >= min_days). A miss is certain
("not an always-on exit"); a hit carries the target false-positive rate.

This is an independent, stdlib-only reimplementation of the format consumed by the
ML-X alert pod, kept byte-exact with that reader. Byte-exactness is proven by
sha256-comparing output against the reference builder on identical input (see
tests) and against the live ML-X bloom at deploy. Do not change the layout without
re-verifying — the reader mmaps these bytes.

Layout: header struct "<8sQIQI" = MAGIC b"L3BLOOM1", m (bits, uint64), k (uint32),
n_added (uint64), min_days (uint32), followed by the m/8-byte bit array. Hashing is
blake2b(ip, 16) split into two 64-bit halves (little-endian; h2 forced odd) and
Kirsch-Mitzenmacher double hashing idx = (h1 + i*h2) mod m; bit idx lives at
bits[idx >> 3], bit (idx & 7), LSB first.
"""
from __future__ import annotations

import csv as _csv
import gzip
import hashlib
import math
import struct
from pathlib import Path
from typing import Iterator

MAGIC = b"L3BLOOM1"
HEADER = struct.Struct("<8sQIQI")


def params(n: int, fpr: float) -> tuple[int, int]:
    """Entry count n + target false-positive rate -> (m bits, k hashes)."""
    n = max(n, 1)
    m = max(8, int(math.ceil(-n * math.log(fpr) / (math.log(2) ** 2))))
    m = (m + 7) // 8 * 8  # round up to a byte boundary
    k = max(1, int(round((m / n) * math.log(2))))
    return m, k


def hash_indices(ip: str, k: int, m: int) -> Iterator[int]:
    d = hashlib.blake2b(ip.encode(), digest_size=16).digest()
    h1 = int.from_bytes(d[:8], "little")
    h2 = int.from_bytes(d[8:], "little") | 1  # odd -> full period
    for i in range(k):
        yield (h1 + i * h2) % m


def _open(path: Path):
    with path.open("rb") as probe:
        gz = probe.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rt", errors="replace") if gz else path.open("r", errors="replace")


def _iter_ips(path: Path, ip_field: str, days_field: str, min_days: int) -> Iterator[str]:
    with _open(path) as f:
        for row in _csv.DictReader(f):
            ip = (row.get(ip_field) or "").strip()
            days = row.get(days_field)
            if not ip or days in (None, ""):
                continue
            try:
                if int(float(days)) >= min_days:
                    yield ip
            except ValueError:
                continue


def build_bloom(feed: Path, out: Path, *, min_days: int, fpr: float,
                ip_field: str = "ip", days_field: str = "percent_days_seen") -> int:
    """Stream the feed twice (count, then set) so GB feeds build in constant memory.
    Returns the number of IPs added (0 if the subset is empty -> no file written)."""
    n = sum(1 for _ in _iter_ips(feed, ip_field, days_field, min_days))
    if n == 0:
        return 0
    m, k = params(n, fpr)
    bits = bytearray(m // 8)
    added = 0
    for ip in _iter_ips(feed, ip_field, days_field, min_days):
        for idx in hash_indices(ip, k, m):
            bits[idx >> 3] |= 1 << (idx & 7)
        added += 1
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    with tmp.open("wb") as f:
        f.write(HEADER.pack(MAGIC, m, k, added, min_days))
        f.write(bits)
    tmp.replace(out)  # atomic: the mmap reader never sees a half-written file
    return added


def contains(bloom: Path, ip: str) -> bool:
    with bloom.open("rb") as f:
        magic, m, k, _n, _md = HEADER.unpack(f.read(HEADER.size))
        if magic != MAGIC:
            raise ValueError("not an L3BLOOM1 file")
        bits = f.read()
    return all((bits[idx >> 3] >> (idx & 7)) & 1 for idx in hash_indices(ip, k, m))
