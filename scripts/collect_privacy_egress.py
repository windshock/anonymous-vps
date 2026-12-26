#!/usr/bin/env python3
"""
collect_privacy_egress.py — Public privacy / shared-egress ranges (Cloudflare + Apple).

Apple iCloud Private Relay and Cloudflare publish official IP lists. These are
**shared / privacy egress** services — a user's traffic exits from someone else's
IP — which is the same relay-egress category as Globalping / Check-Host, and a
*different* category from the mainstream-cloud **hosting** ranges this repo
excludes. So this is a context layer, **never a detection / block list**.

Sources (public, free):
  A  CF geofeed   https://api.cloudflare.com/local-ip-ranges.csv    (cidr,cc,region,city)
  B  Apple relay  https://mask-api.icloud.com/egress-ip-ranges.csv  (cidr,cc,region,city)
  C  CF proxy     https://www.cloudflare.com/ips-v4 , ips-v6         (one CIDR per line)

Classes (infrastructure attribution only):
  APPLE_PRIVATE_RELAY  an Apple-listed egress range not inside Cloudflare's ranges
  CF_APPLE_RELAY       an Apple-listed egress range that *is* inside Cloudflare's ranges
                       (Apple's second hop partly runs on Cloudflare)
  CF_RESIDUAL          Cloudflare's own published proxy/edge ranges, not in Apple's list.
                       NOT confirmed egress — CF's edge is mostly inbound CDN; WARP egress
                       is NOT in any of these public lists. See docs/relay/cloudflare.md.

Set algebra is on integer address intervals (not CIDR string compare); IPv4 + IPv6.
The raw 150k–285k-row source lists are NOT committed — only the classified, collapsed
context is. A failed download keeps the previous output (no empty overwrite).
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
            res = []
            for s, e in self.iv[v]:
                cur = s
                for os, oe in other.iv[v]:
                    if oe < cur or os > e:
                        continue
                    if os > cur:
                        res.append((cur, min(os - 1, e)))
                    cur = max(cur, oe + 1)
                    if cur > e:
                        break
                if cur <= e:
                    res.append((cur, e))
            out.iv[v] = out._norm(res)
        return out

    def cidrs(self, version: int):
        fam = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
        for s, e in self.iv[version]:
            for net in ipaddress.summarize_address_range(fam(s), fam(e)):
                yield net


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


def _overlaps(intervals: list[tuple[int, int]], lo: int, hi: int) -> bool:
    """intervals: sorted disjoint [(start, end), …]. True if any overlaps [lo, hi]."""
    i = bisect.bisect_right(intervals, (hi, 1 << 128)) - 1  # last interval with start <= hi
    return i >= 0 and intervals[i][1] >= lo


def _sortkey(cidr: str) -> tuple[int, int]:
    net = ipaddress.ip_network(cidr, strict=False)
    return (net.version, int(net.network_address))


def collect() -> list[dict] | None:
    raw = {name: _fetch(url) for name, url in SOURCES.items()}
    if not raw["apple_relay"] or not (raw["cf_geofeed"] or raw["cf_proxy_v4"]):
        print("⚠  required source(s) missing — keeping previous output", file=sys.stderr)
        return None

    apple = _geofeed_rows(raw["apple_relay"])                       # (cidr, cc)
    cf_cidrs = _cidr_lines(raw["cf_proxy_v4"] or "") + _cidr_lines(raw["cf_proxy_v6"] or "")
    cf_cidrs += [c for c, _ in _geofeed_rows(raw["cf_geofeed"] or "")]
    cf_iv = RangeSet.of(cf_cidrs).iv                                # for fast membership
    apple_rs = RangeSet.of(c for c, _ in apple)
    cf_proxy_rs = RangeSet.of(_cidr_lines(raw["cf_proxy_v4"] or "") + _cidr_lines(raw["cf_proxy_v6"] or ""))

    # Classify each Apple prefix by whether it overlaps Cloudflare's ranges, keeping its
    # country; collapse per (class, country, version) so contiguous blocks merge.
    groups: dict[tuple, list[tuple[int, int]]] = defaultdict(list)
    for cidr, cc in apple:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        v = net.version
        lo, hi = int(net.network_address), int(net.broadcast_address)
        cls = "CF_APPLE_RELAY" if _overlaps(cf_iv[v], lo, hi) else "APPLE_PRIVATE_RELAY"
        groups[(cls, cc, v)].append((lo, hi))

    rows: list[dict] = []
    for (cls, cc, v), ivs in groups.items():
        fam = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
        src = "apple_relay+cloudflare" if cls == "CF_APPLE_RELAY" else "apple_relay"
        for lo, hi in RangeSet._norm(ivs):
            for net in ipaddress.summarize_address_range(fam(lo), fam(hi)):
                rows.append({"cidr": str(net), "class": cls, "country": cc,
                             "ip_version": f"v{v}", "source": src})

    # CF_RESIDUAL: Cloudflare's own published proxy/edge ranges, minus Apple (small list).
    for v in (4, 6):
        for net in (cf_proxy_rs - apple_rs).cidrs(v):
            rows.append({"cidr": str(net), "class": "CF_RESIDUAL", "country": "",
                         "ip_version": f"v{v}", "source": "cloudflare_ips"})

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
    from collections import Counter
    by_class = Counter(r["class"] for r in rows)
    print(f"🛰  {len(rows)} ranges ({dict(by_class)}); {len(kr)} KR")
    if args.dry_run:
        return
    write_rows(OUT_ALL, rows)
    write_rows(OUT_KR, kr)
    print(f"✅ {len(rows)} -> {OUT_ALL}; {len(kr)} -> {OUT_KR}")


if __name__ == "__main__":
    main()
