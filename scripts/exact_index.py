#!/usr/bin/env python3
"""Exact IPv4 membership index (L3EXACT1) for the anonymous-vps residential-proxy set.

A lossless alternative to the L3BLOOM1 Bloom filter: the selected IPv4 set is stored
as a /16 prefix-offset table plus sorted uint16 suffixes, so membership is *exact*
(no false positives) in ~10.8 MB; an optional metadata block (FLAG_META) adds the
per-IP observation percentage and last-seen age. Lookup is mmap + binary search in a
/16 slice. The reader is standard-library only (mmap/struct/ipaddress/hashlib).

`L3EXACTM1` is NOT a separate format — it is just the name of the metadata profile of
L3EXACT1 (same magic, version 1, FLAG_META set).

File layout (all little-endian):

    magic        8s   b"L3EXACT1"
    version      H    = 1
    flags        H    bit0 = FLAG_META (metadata block present)
    entry_count  Q    number of unique IPv4 addresses
    min_days     B    selection threshold in feed-days (25; i.e. percent_days_seen >= 83)
    window_days  B    observation window (30)
    reserved     H    = 0
    generated_at Q    epoch seconds (UTC) the index was built
    reference_at Q    epoch seconds (UTC) that last_seen_days_ago is measured from
                      (the feed's newest observation)
    src_sha256   32s  sha256 of the source feed file this was built from
    --- body ---
    prefix_off   (65537) u32   cumulative, non-decreasing; /16 p -> suffixes[off[p]:off[p+1]]
    suffixes     (entry_count) u16   low 16 bits, ascending within each /16 slice
    percent      (entry_count) u8    [FLAG_META] percent_days_seen (0..100, raw from feed)
    days_ago     (entry_count) u8    [FLAG_META] last-seen age in days at reference_at (0..255)
    --- trailer ---
    body_sha256  32s   sha256 of every byte before this trailer

Integrity: the reader verifies magic/version/flags, the exact file length, the prefix
offset table (off[0]==0, non-decreasing, off[65536]==entry_count, all <= entry_count),
metadata value ranges, and the trailing sha256 **once at load** (not per lookup). A file
that fails any check is refused, so a corrupt download never activates and the caller
keeps its last good index. The sha256 proves the bytes are internally consistent; it does
*not* by itself prove who produced them (use the transport/signing for authenticity).

The builder uses numpy and is not constant-memory: it materialises the sorted uint32
set and derived arrays (peak ~a few hundred MB for ~5 M entries; see exact_index_bench).
The reader and the public CLI do not need numpy.
"""
from __future__ import annotations

import hashlib
import ipaddress
import mmap
import struct
import time
from pathlib import Path

MAGIC = b"L3EXACT1"
VERSION = 1
FLAG_META = 1
KNOWN_FLAGS = FLAG_META
HEADER = struct.Struct("<8sHHQBBHQQ32s")   # 72 bytes
PREFIX_ENTRIES = 65537                       # 65536 /16 buckets + 1 sentinel
WINDOW_DAYS = 30
SHA = 32


def parse_ipv4(s: str):
    """Strict dotted-quad IPv4 parse. Returns (uint32, "OK"), (None, "UNSUPPORTED")
    for IPv6, or (None, "INVALID") otherwise. Rejects shorthand like "127.1" and "0"
    and leading zeros (consistent with proxy_check.py / ipaddress)."""
    try:
        addr = ipaddress.ip_address(s)
    except ValueError:
        return None, "INVALID"
    if addr.version != 4:
        return None, "UNSUPPORTED"
    return int(addr), "OK"


def int_to_ip(v: int) -> str:
    if not isinstance(v, int) or not 0 <= v <= 0xFFFFFFFF:
        raise ValueError("ipv4 int out of range")
    return str(ipaddress.IPv4Address(v))


def build(sorted_unique_u32, out: Path, *, min_days: int, generated_at: int,
          reference_at: int = 0, src_sha256: bytes = b"\x00" * 32,
          percent=None, days_ago=None, window_days: int = WINDOW_DAYS) -> int:
    """Write an L3EXACT1 index. `sorted_unique_u32` must be strictly ascending unique
    uint32 (the caller deduplicates/sorts; duplicates or disorder raise). If metadata
    is wanted, pass BOTH `percent` (0..100) and `days_ago` (0..255), uint8-range integer
    iterables aligned to the same order as the IPs (one-of raises). Returns entry count."""
    import numpy as np

    ips = np.ascontiguousarray(sorted_unique_u32, dtype=np.uint32)
    n = int(ips.size)
    if n and not np.all(np.diff(ips.astype(np.int64)) > 0):
        raise ValueError("input must be strictly ascending and unique (deduplicate first)")
    if (percent is None) != (days_ago is None):
        raise ValueError("percent and days_ago must both be given or both omitted")
    has_meta = percent is not None

    prefix = (ips >> 16).astype(np.uint32)
    counts = np.bincount(prefix, minlength=65536).astype(np.uint64)
    off = np.zeros(PREFIX_ENTRIES, dtype="<u4")
    off[1:] = np.cumsum(counts)
    suffix = (ips & 0xFFFF).astype("<u2")

    pct_bytes = dga_bytes = b""
    if has_meta:
        pct = np.asarray(percent)
        dga = np.asarray(days_ago)
        if pct.shape != (n,) or dga.shape != (n,):
            raise ValueError("percent/days_ago must align 1:1 with the IP set")
        if pct.size and (int(pct.min()) < 0 or int(pct.max()) > 100):
            raise ValueError("percent must be in [0, 100]")
        if dga.size and (int(dga.min()) < 0 or int(dga.max()) > 255):
            raise ValueError("days_ago must be in [0, 255] (clip/flag before building)")
        pct_bytes = pct.astype(np.uint8).tobytes()
        dga_bytes = dga.astype(np.uint8).tobytes()

    header = HEADER.pack(MAGIC, VERSION, FLAG_META if has_meta else 0, n,
                         min_days & 0xFF, window_days & 0xFF, 0,
                         generated_at & 0xFFFFFFFFFFFFFFFF, reference_at & 0xFFFFFFFFFFFFFFFF,
                         src_sha256[:32].ljust(32, b"\x00"))
    h = hashlib.sha256()
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(out.suffix + ".tmp")
    with tmp.open("wb") as f:
        for part in (header, off.tobytes(), suffix.tobytes(), pct_bytes, dga_bytes):
            if part:
                f.write(part)
                h.update(part)
        f.write(h.digest())
    tmp.replace(out)                 # atomic: a reader never sees a half-written file
    return n


class ExactIndex:
    """Read-only mmap view over an L3EXACT1 file. Full validation runs once at open
    (so a corrupt file is refused); lookups then touch only O(log n) pages."""

    def __init__(self, path, *, verify: bool = True):
        self.path = Path(path)
        self._f = self.path.open("rb")
        size = self._f.seek(0, 2)
        floor = HEADER.size + PREFIX_ENTRIES * 4 + SHA
        if size < floor:
            self._f.close()
            raise ValueError("file too small for L3EXACT1")
        self.mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ)
        (magic, ver, flags, n, min_days, window, _res,
         gen, ref, src) = HEADER.unpack(self.mm[:HEADER.size])
        if magic != MAGIC:
            self.close()
            raise ValueError("not an L3EXACT1 file")
        if ver != VERSION:
            self.close()
            raise ValueError(f"unsupported L3EXACT1 version {ver}")
        if flags & ~KNOWN_FLAGS:
            self.close()
            raise ValueError("unknown L3EXACT1 flags")
        if _res != 0:
            self.close()
            raise ValueError("reserved field must be 0")
        self.count = n
        self.min_days = min_days
        self.window_days = window or WINDOW_DAYS
        self.has_meta = bool(flags & FLAG_META)
        self.generated_at = gen
        self.reference_at = ref
        self.src_sha256 = src
        self._off0 = HEADER.size
        self._suf0 = self._off0 + PREFIX_ENTRIES * 4
        self._pct0 = self._suf0 + n * 2
        self._dga0 = self._pct0 + n
        body_end = (self._dga0 + n) if self.has_meta else self._pct0
        if size != body_end + SHA:
            self.close()
            raise ValueError("L3EXACT1 length does not match header")
        if verify:
            try:
                self._verify_full()
            except ValueError:
                self.close()
                raise

    def _verify_full(self) -> None:
        """Structural + integrity validation; raises ValueError on any problem."""
        n = self.count
        offs = struct.unpack_from("<%dI" % PREFIX_ENTRIES, self.mm, self._off0)
        if offs[0] != 0 or offs[-1] != n:
            raise ValueError("prefix offset bounds invalid")
        prev = 0
        for o in offs:
            if o < prev or o > n:
                raise ValueError("prefix offset not monotonic / out of range")
            prev = o
        if self.has_meta and n:
            if max(self.mm[self._pct0:self._pct0 + n]) > 100:
                raise ValueError("percent_days_seen out of range")
            # days_ago is uint8 by construction; nothing to range-check
        if hashlib.sha256(self.mm[:-SHA]).digest() != self.mm[-SHA:]:
            raise ValueError("sha256 integrity check failed")

    # verify() kept for callers that want an explicit re-check; open already verifies.
    def verify(self) -> bool:
        try:
            self._verify_full()
            return True
        except ValueError:
            return False

    def _off(self, p: int) -> int:
        return struct.unpack_from("<I", self.mm, self._off0 + p * 4)[0]

    def _suf(self, i: int) -> int:
        return struct.unpack_from("<H", self.mm, self._suf0 + i * 2)[0]

    def _row(self, v: int) -> int:
        p = v >> 16
        lo, hi = self._off(p), self._off(p + 1)
        end, tgt = hi, v & 0xFFFF
        while lo < hi:
            mid = (lo + hi) >> 1
            if self._suf(mid) < tgt:
                lo = mid + 1
            else:
                hi = mid
        return lo if (lo < end and self._suf(lo) == tgt) else -1

    def contains_int(self, v: int) -> bool:
        return isinstance(v, int) and 0 <= v <= 0xFFFFFFFF and self._row(v) >= 0

    def contains(self, ip: str) -> bool:
        v, status = parse_ipv4(ip)
        return status == "OK" and self._row(v) >= 0

    def lookup(self, ip: str, now: float | None = None) -> dict:
        """String-input lookup. membership in MATCH/NO/INVALID/UNSUPPORTED. With
        metadata, last_seen_days_ago is aged from reference_at to `now` (UTC epoch,
        default current time); day-granularity, so it is approximate."""
        v, status = parse_ipv4(ip)
        if status != "OK":
            return {"ip": ip, "membership": status}
        i = self._row(v)
        if i < 0:
            return {"ip": ip, "membership": "NO"}
        out = {"ip": ip, "membership": "MATCH", "match_type": "exact"}
        if self.has_meta:
            pct = self.mm[self._pct0 + i]
            stored = self.mm[self._dga0 + i]
            now = time.time() if now is None else now
            aged = stored + max(0, int((now - self.reference_at) // 86400))
            out["percent_days_seen"] = pct
            out["observed_days"] = round(pct * self.window_days / 100)   # estimate from percent
            out["observation_window_days"] = self.window_days
            out["last_seen_days_ago"] = min(aged, 0xFFFFFFFF)
            out["snapshot_at"] = self.generated_at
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
