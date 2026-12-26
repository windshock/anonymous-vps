#!/usr/bin/env python3
"""
collect_privacy_egress.py — Public privacy / shared-egress ranges (Cloudflare + Apple).

Apple iCloud Private Relay and Cloudflare publish official IP lists. These are
**shared / privacy egress** services — a user's traffic exits from someone else's
IP — the same relay-egress category as Globalping / Check-Host, and a *different*
category from the mainstream-cloud **hosting** ranges this repo excludes. So this
is a context layer, **never a detection / block list**.

Sources (public, free — all four are required; a missing one keeps the prior output):
  A  CF geofeed   https://api.cloudflare.com/local-ip-ranges.csv    (cidr,cc,region,city)
  B  Apple relay  https://mask-api.icloud.com/egress-ip-ranges.csv  (cidr,cc,region,city)
  C  CF proxy     https://www.cloudflare.com/ips-v4 , ips-v6         (one CIDR per line)

Classes (infrastructure attribution only; CF_ALL = A ∪ C):
  APPLE_PRIVATE_RELAY   B − CF_ALL   Apple egress not inside Cloudflare's ranges (country: Apple)
  CF_APPLE_RELAY        B ∩ CF_ALL   Apple egress that is inside Cloudflare's ranges (country: Apple)
  CF_RESIDUAL           C − B        Cloudflare's own published proxy/edge ranges, minus Apple
  CF_GEOFEED_RESIDUAL   A − B        Cloudflare geofeed minus Apple — country-tagged analysis
                                     candidate. NOT asserted to be WARP (see docs/relay/cloudflare.md).

Partially-overlapping Apple ranges are **split** at the exact Cloudflare boundary (e.g. an Apple
/24 half-inside Cloudflare yields a /25 CF_APPLE_RELAY + a /25 APPLE_PRIVATE_RELAY). Set algebra is
on integer address intervals (not CIDR string compare); IPv4 + IPv6; collapsed per
(class, country, ip_version). The raw 150k–285k-row sources are not committed — only the classified
context. CF_RESIDUAL and CF_GEOFEED_RESIDUAL may overlap (different sources/meaning); not de-duped.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import ipaddress
import sys
from collections import Counter, defaultdict
import urllib.request
from pathlib import Path

from data_model import ROOT

SOURCES = {
    "cf_geofeed": "https://api.cloudflare.com/local-ip-ranges.csv",
    "apple_relay": "https://mask-api.icloud.com/egress-ip-ranges.csv",
    "cf_proxy_v4": "https://www.cloudflare.com/ips-v4",
    "cf_proxy_v6": "https://www.cloudflare.com/ips-v6",
}
OUT_ALL = ROOT / "generated" / "context" / "privacy-egress.csv"
OUT_KR = ROOT / "generated" / "context" / "privacy-egress-kr.csv"
FIELDNAMES = ["cidr", "class", "country", "ip_version", "source"]
SOURCE_LABEL = {
    "APPLE_PRIVATE_RELAY": "apple_relay",
    "CF_APPLE_RELAY": "apple_relay+cloudflare",
    "CF_RESIDUAL": "cloudflare_ips",
    "CF_GEOFEED_RESIDUAL": "cf_geofeed",
}
USER_AGENT = "anonymous-vps-intel/1.0 (+https://github.com/windshock/anonymous-vps)"


# --------------------------------------------------------------------------- #
# Integer-interval set over IP ranges (per family), collapsing back to CIDRs.
# --------------------------------------------------------------------------- #
class RangeSet:
    """Disjoint, sorted [start, end] integer intervals per IP version (4 and 6)."""

    def __init__(self) -> None:
        self.iv: dict[int, list[tuple[int, int]]] = {4: [], 6: []}

    @staticmethod
    def _norm(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        for s, e in sorted(intervals):
            if out and s <= out[-1][1] + 1:
                out[-1] = (out[-1][0], max(out[-1][1], e))
            else:
                out.append((s, e))
        return out

    @classmethod
    def of(cls, cidrs) -> "RangeSet":
        rs = cls()
        for c in cidrs:
            try:
                net = ipaddress.ip_network(c.strip(), strict=False)
            except ValueError:
                continue
            rs.iv[net.version].append((int(net.network_address), int(net.broadcast_address)))
        for v in (4, 6):
            rs.iv[v] = cls._norm(rs.iv[v])
        return rs

    def __or__(self, other: "RangeSet") -> "RangeSet":
        out = RangeSet()
        for v in (4, 6):
            out.iv[v] = self._norm(self.iv[v] + other.iv[v])
        return out

    def __and__(self, other: "RangeSet") -> "RangeSet":
        out = RangeSet()
        for v in (4, 6):
            a, b = self.iv[v], other.iv[v]
            i = j = 0
            res = []
            while i < len(a) and j < len(b):
                lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
                if lo <= hi:
                    res.append((lo, hi))
                if a[i][1] < b[j][1]:
                    i += 1
                else:
                    j += 1
            out.iv[v] = res
        return out

    def __sub__(self, other: "RangeSet") -> "RangeSet":
        out = RangeSet()
        for v in (4, 6):
            ends = [e for _, e in other.iv[v]]
            res = []
            for s, e in self.iv[v]:
                res.extend(_split(s, e, other.iv[v], ends)[1])  # outside = self − other
            out.iv[v] = out._norm(res)
        return out

    def cidrs(self, version: int):
        fam = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        for s, e in self.iv[version]:
            for net in ipaddress.summarize_address_range(fam(s), fam(e)):
                yield net


def _split(lo: int, hi: int, iv: list[tuple[int, int]], ends: list[int]):
    """Split [lo, hi] by the sorted disjoint intervals `iv` (with precomputed `ends`).

    Returns (inside, outside): the parts of [lo, hi] that are / are not covered by `iv`,
    each a list of (start, end). This is what splits a partially-overlapping range at the
    exact boundary instead of attributing the whole range to the overlapping set."""
    inside: list[tuple[int, int]] = []
    outside: list[tuple[int, int]] = []
    i = bisect.bisect_left(ends, lo)  # first interval whose end >= lo
    cur = lo
    while i < len(iv) and iv[i][0] <= hi:
        s, e = iv[i]
        if s > cur:
            outside.append((cur, s - 1))
        inside.append((max(s, cur), min(e, hi)))
        cur = min(e, hi) + 1
        if cur > hi:
            break
        i += 1
    if cur <= hi:
        outside.append((cur, hi))
    return inside, outside


# --------------------------------------------------------------------------- #
def _fetch(url: str) -> str | None:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001 — a failed source keeps the previous output
        print(f"⚠  fetch {url}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None


def _geofeed_rows(text: str) -> list[tuple[str, str]]:
    """(cidr, country) from an RFC8805-style geofeed CSV."""
    out = []
    for row in csv.reader(l for l in text.splitlines() if l.strip() and not l.startswith("#")):
        if row and row[0].strip():
            out.append((row[0].strip(), (row[1].strip().upper() if len(row) > 1 else "")))
    return out


def _cidr_lines(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def _sortkey(cidr: str) -> tuple[int, int]:
    net = ipaddress.ip_network(cidr, strict=False)
    return (net.version, int(net.network_address))


def _prefix(cidr: str):
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return None
    return net.version, int(net.network_address), int(net.broadcast_address)


def collect() -> list[dict] | None:
    raw = {name: _fetch(url) for name, url in SOURCES.items()}
    # All four sources are required for the full classification; a missing/failed source
    # keeps the previously committed output (no partial overwrite).
    missing = [k for k, v in raw.items() if v is None]
    if missing:
        print(f"⚠  required source(s) unavailable {missing} — keeping previous output", file=sys.stderr)
        return None

    apple = _geofeed_rows(raw["apple_relay"])          # (cidr, cc)
    geo = _geofeed_rows(raw["cf_geofeed"])             # (cidr, cc)
    cf_proxy = _cidr_lines(raw["cf_proxy_v4"]) + _cidr_lines(raw["cf_proxy_v6"])
    if not apple or not geo or not cf_proxy:
        print("⚠  a source parsed to zero rows — keeping previous output", file=sys.stderr)
        return None

    cf_all = RangeSet.of(c for c, _ in geo) | RangeSet.of(cf_proxy)     # A ∪ C
    b_all = RangeSet.of(c for c, _ in apple)                           # B
    cf_ends = {v: [e for _, e in cf_all.iv[v]] for v in (4, 6)}
    b_ends = {v: [e for _, e in b_all.iv[v]] for v in (4, 6)}

    groups: dict[tuple, list[tuple[int, int]]] = defaultdict(list)

    # Apple: split each prefix at the Cloudflare boundary, keeping Apple's country.
    for cidr, cc in apple:
        pfx = _prefix(cidr)
        if pfx is None:
            continue
        v, lo, hi = pfx
        inside, outside = _split(lo, hi, cf_all.iv[v], cf_ends[v])
        groups[("CF_APPLE_RELAY", cc, v)].extend(inside)
        groups[("APPLE_PRIVATE_RELAY", cc, v)].extend(outside)

    # CF geofeed residual: A − B, keeping the geofeed country.
    for cidr, cc in geo:
        pfx = _prefix(cidr)
        if pfx is None:
            continue
        v, lo, hi = pfx
        _, outside = _split(lo, hi, b_all.iv[v], b_ends[v])
        groups[("CF_GEOFEED_RESIDUAL", cc, v)].extend(outside)

    # CF_RESIDUAL: C − B (unchanged meaning, country "").
    for cidr in cf_proxy:
        pfx = _prefix(cidr)
        if pfx is None:
            continue
        v, lo, hi = pfx
        _, outside = _split(lo, hi, b_all.iv[v], b_ends[v])
        groups[("CF_RESIDUAL", "", v)].extend(outside)

    rows: list[dict] = []
    for (cls, cc, v), ivs in groups.items():
        fam = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
        for lo, hi in RangeSet._norm(ivs):
            for net in ipaddress.summarize_address_range(fam(lo), fam(hi)):
                rows.append({"cidr": str(net), "class": cls, "country": cc,
                             "ip_version": f"v{v}", "source": SOURCE_LABEL[cls]})
    rows.sort(key=lambda r: (r["class"], r["ip_version"], _sortkey(r["cidr"])))
    return rows



def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES)
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser(description="Collect public privacy / shared-egress ranges")
    ap.add_argument("--dry-run", action="store_true", help="print counts, write nothing")
    args = ap.parse_args()

    rows = collect()
    if rows is None:
        sys.exit(2)  # sources unavailable; caller keeps the committed files
    kr = [r for r in rows if r["country"] == "KR"]
    by_class = Counter(r["class"] for r in rows)
    print(f"🛰  {len(rows)} ranges ({dict(by_class)}); {len(kr)} KR")
    if args.dry_run:
        return
    write_rows(OUT_ALL, rows)
    write_rows(OUT_KR, kr)
    print(f"✅ {len(rows)} -> {OUT_ALL}; {len(kr)} -> {OUT_KR}")


if __name__ == "__main__":
    main()
