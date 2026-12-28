#!/usr/bin/env python3
"""Exact IPv4 membership index (L3EXACT1) for the anonymous-vps residential-proxy set.

A lossless alternative to the L3BLOOM1 Bloom filter: it stores the exact selected
IPv4 set as a /16 prefix-offset table plus sorted uint16 suffixes, so membership is
*exact* (no false positives) in ~10.8 MB, and an optional metadata block adds the
per-IP observation count and last-seen age. Lookup is mmap + binary search within a
/16 slice; stdlib only.

File layout (all little-endian):

    magic        8s   b"L3EXACT1"
    version      H    = 1
    flags        H    bit0 = has_metadata
    entry_count  Q    number of unique IPv4 addresses
    min_days     B    selection threshold (feed days; here 25, i.e. percent>=83)
    _pad         B
    reserved     H
    generated_at Q    epoch seconds the index was built
    reference_at Q    epoch seconds that days_ago is measured from (feed newest obs)
    src_sha256   32s  sha256 of the source feed file this was built from
    --- body ---
    prefix_off   (65537) u32   cumulative offsets: /16 p -> suffixes[off[p]:off[p+1]]
    suffixes     (entry_count) u16   low 16 bits, sorted within each /16 slice
    percent      (entry_count) u8    [present iff has_metadata] percent_days_seen
    days_ago     (entry_count) u8    [present iff has_metadata] last-seen age at reference_at
    --- trailer ---
    body_sha256  32s   sha256 of every byte before this trailer (integrity)

The trailing sha256 lets a reader reject truncated/corrupt files. A reader that only
needs membership can ignore the metadata block. Build is streaming/constant-memory
over a sorted unique uint32 iterator; the writer replaces the file atomically.
"""
from __future__ import annotations

import hashlib
import mmap
import socket
import struct
from pathlib import Path

MAGIC = b"L3EXACT1"
VERSION = 1
FLAG_META = 1
HEADER = struct.Struct("<8sHHQBBHQQ32s")   # 72 bytes
PREFIX_ENTRIES = 65537                       # 65536 /16 buckets + 1 sentinel
SHA = 32


def ip_to_int(ip: str) -> int | None:
    """IPv4 dotted string -> uint32, or None (rejects IPv6 and malformed input)."""
    try:
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    except OSError:
        return None


def int_to_ip(v: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", v & 0xFFFFFFFF))


def build(sorted_unique_u32, out: Path, *, min_days: int, generated_at: int,
          reference_at: int = 0, src_sha256: bytes = b"\x00" * 32,
          percent=None, days_ago=None) -> int:
    """Write an L3EXACT1 index. `sorted_unique_u32` is a strictly ascending iterable
    of uint32. If `percent`/`days_ago` (uint8 iterables, aligned to the same order)
    are given, a metadata block is written. Returns the entry count."""
    import numpy as np

    ips = np.asarray(sorted_unique_u32, dtype=np.uint32)
    n = int(ips.size)
    if n and not np.all(np.diff(ips.astype(np.int64)) > 0):
        raise ValueError("input must be strictly ascending and unique")
    prefix = (ips >> 16).astype(np.uint32)
    counts = np.bincount(prefix, minlength=65536).astype(np.uint32)
    off = np.zeros(PREFIX_ENTRIES, dtype="<u4")
    off[1:] = np.cumsum(counts)
    suffix = (ips & 0xFFFF).astype("<u2")

    has_meta = percent is not None and days_ago is not None
    flags = FLAG_META if has_meta else 0
    header = HEADER.pack(MAGIC, VERSION, flags, n, min_days & 0xFF, 0, 0,
                         generated_at & 0xFFFFFFFFFFFFFFFF, reference_at & 0xFFFFFFFFFFFFFFFF,
                         src_sha256[:32].ljust(32, b"\x00"))
    h = hashlib.sha256()
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    with tmp.open("wb") as f:
        for part in (header, off.tobytes(), suffix.tobytes()):
            f.write(part)
            h.update(part)
        if has_meta:
            pct = np.asarray(percent, dtype=np.uint8)
            dga = np.asarray(days_ago, dtype=np.uint8)
            if pct.size != n or dga.size != n:
                raise ValueError("metadata length mismatch")
            for part in (pct.tobytes(), dga.tobytes()):
                f.write(part)
                h.update(part)
        f.write(h.digest())
    tmp.replace(out)
    return n


class ExactIndex:
    """Read-only mmap view over an L3EXACT1 file. Touches O(log n) pages per lookup,
    so a lookup-only consumer never pages in the whole file."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._f = self.path.open("rb")
        size = self._f.seek(0, 2)
        if size < HEADER.size + PREFIX_ENTRIES * 4 + SHA:
            self._f.close()
            raise ValueError("file too small for L3EXACT1")
        self.mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        (magic, ver, flags, n, min_days, _pad, _res,
         gen, ref, src) = HEADER.unpack(self.mm[:HEADER.size])
        if magic != MAGIC:
            self.close()
            raise ValueError("not an L3EXACT1 file")
        if ver != VERSION:
            self.close()
            raise ValueError(f"unsupported L3EXACT1 version {ver}")
        self.count = n
        self.min_days = min_days
        self.has_meta = bool(flags & FLAG_META)
        self.generated_at = gen
        self.reference_at = ref
        self.src_sha256 = src
        self._off0 = HEADER.size
        self._suf0 = self._off0 + PREFIX_ENTRIES * 4
        self._pct0 = self._suf0 + n * 2
        self._dga0 = self._pct0 + n
        expected = self._dga0 + n if self.has_meta else self._pct0
        if size != expected + SHA:
            self.close()
            raise ValueError("L3EXACT1 length does not match header")

    def verify(self) -> bool:
        """Recompute the trailer sha256 (reads the whole file; do once at load, not per lookup)."""
        body = self.mm[:-SHA]
        return hashlib.sha256(body).digest() == self.mm[-SHA:]

    def _off(self, p: int) -> int:
        return struct.unpack_from("<I", self.mm, self._off0 + p * 4)[0]

    def _suf(self, i: int) -> int:
        return struct.unpack_from("<H", self.mm, self._suf0 + i * 2)[0]

    def _row(self, v: int):
        """Return the row index of v, or -1."""
        p = v >> 16
        lo, hi = self._off(p), self._off(p + 1)
        tgt = v & 0xFFFF
        end = hi
        while lo < hi:
            mid = (lo + hi) >> 1
            if self._suf(mid) < tgt:
                lo = mid + 1
            else:
                hi = mid
        if lo < end and self._suf(lo) == tgt:
            return lo
        return -1

    def contains(self, ip) -> bool:
        v = ip if isinstance(ip, int) else ip_to_int(ip)
        if v is None or not 0 <= v <= 0xFFFFFFFF:
            return False
        return self._row(v) >= 0

    def lookup(self, ip) -> dict:
        v = ip if isinstance(ip, int) else ip_to_int(ip)
        if v is None or not 0 <= v <= 0xFFFFFFFF:
            return {"ip": ip, "membership": "INVALID"}
        i = self._row(v)
        if i < 0:
            return {"ip": ip, "membership": "NO"}
        out = {"ip": ip, "membership": "MATCH", "match_type": "exact"}
        if self.has_meta:
            out["percent_days_seen"] = self.mm[self._pct0 + i]
            out["last_seen_days_ago"] = self.mm[self._dga0 + i]
        return out

    def close(self):
        if getattr(self, "mm", None):
            self.mm.close()
            self.mm = None
        if getattr(self, "_f", None):
            self._f.close()
            self._f = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()
