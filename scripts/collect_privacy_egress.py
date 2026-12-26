#!/usr/bin/env python3
"""
collect_privacy_egress.py — Public privacy / shared-egress ranges (Cloudflare + Apple),
the single producer of this intel for downstream consumers (e.g. ML-X).

Apple iCloud Private Relay and Cloudflare publish official IP lists. These are
**shared / privacy egress** services — a user's traffic exits from someone else's
IP — the same relay-egress category as Globalping / Check-Host, and a *different*
category from the mainstream-cloud **hosting** ranges this repo excludes. So this
is a context layer, **never a detection / block list**.

Sources (public, free — all required; a missing/invalid one keeps the prior output):
  A  cf_geofeed   https://api.cloudflare.com/local-ip-ranges.csv    (cidr,cc,region,city)
  B  apple_relay  https://mask-api.icloud.com/egress-ip-ranges.csv  (cidr,cc,region,city)
  C  cf_proxy     https://www.cloudflare.com/ips-v4 , ips-v6         (one CIDR per line)
  D  as13335      https://stat.ripe.net/data/announced-prefixes/...  (RIPEstat JSON)

Artifacts (generated/context/):
  privacy-egress.csv / -kr.csv      classified context (cidr,class,country,ip_version,source)
  privacy-membership-v1.csv.gz      per-source origin (cidr,source,country,ip_version) — lets a
                                    consumer reconstruct A/B/C/D and reproduce its own classification
  privacy-manifest-v1.json          schema/dataset versions, per-source + per-artifact checksums

privacy-egress.csv classes (CF_ALL = A ∪ C; D is NOT used here, only in membership):
  APPLE_PRIVATE_RELAY  B − CF_ALL    CF_APPLE_RELAY       B ∩ CF_ALL
  CF_RESIDUAL          C − B         CF_GEOFEED_RESIDUAL  A − B

Set algebra is on integer address intervals; IPv4 + IPv6; collapsed per (class/source, country,
ip_version); CIDR string compare is not used. Raw 150k–285k-row sources are not committed. The
membership gzip is deterministic (sorted rows, mtime 0). AS13335 is NOT treated as a risk list —
D is context to reproduce the consumer's classification.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
import urllib.request
from pathlib import Path

from data_model import ROOT

SOURCES = {
    "cf_geofeed": "https://api.cloudflare.com/local-ip-ranges.csv",
    "apple_relay": "https://mask-api.icloud.com/egress-ip-ranges.csv",
    "cf_proxy_v4": "https://www.cloudflare.com/ips-v4",
    "cf_proxy_v6": "https://www.cloudflare.com/ips-v6",
    "as13335": "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335",
}
OUT_ALL = ROOT / "generated" / "context" / "privacy-egress.csv"
OUT_KR = ROOT / "generated" / "context" / "privacy-egress-kr.csv"
OUT_MEMBERSHIP = ROOT / "generated" / "context" / "privacy-membership-v1.csv.gz"
OUT_MANIFEST = ROOT / "generated" / "context" / "privacy-manifest-v1.json"
OUT_STATUS = ROOT / "generated" / "context" / "privacy-status-v1.json"
# logical contract sources -> the raw SOURCES keys they combine
LOGICAL = {"cf_geofeed": ["cf_geofeed"], "apple_relay": ["apple_relay"],
           "cf_proxy": ["cf_proxy_v4", "cf_proxy_v6"], "as13335": ["as13335"]}
FIELDNAMES = ["cidr", "class", "country", "ip_version", "source"]
MEMBERSHIP_FIELDS = ["cidr", "source", "country", "ip_version"]
SCHEMA_VERSION = 1
SOURCE_LABEL = {
    "APPLE_PRIVATE_RELAY": "apple_relay",
    "CF_APPLE_RELAY": "apple_relay+cloudflare",
    "CF_RESIDUAL": "cloudflare_ips",
    "CF_GEOFEED_RESIDUAL": "cf_geofeed",
}
# Fraction below which a shrunk source (vs the last manifest) is treated as abnormal.
MIN_RECORD_FRACTION = 0.5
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

    Returns (inside, outside): the parts of [lo, hi] that are / are not covered by `iv`.
    This splits a partially-overlapping range at the exact boundary."""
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
# Fetch (with metadata + basic validity) and parse
# --------------------------------------------------------------------------- #
def _fetch(url: str) -> dict | None:
    """Return {text, last_modified, etag, sha256, bytes, fetched_at_utc} or None.

    A transport error, a non-200, or an HTML body where a CSV/JSON is expected (an error
    page served with HTTP 200) is treated as a failure so the caller keeps the prior output."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
            headers = r.headers
            status = r.status
    except Exception as exc:  # noqa: BLE001
        print(f"⚠  fetch {url}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None
    if status != 200:
        print(f"⚠  fetch {url}: HTTP {status}", file=sys.stderr)
        return None
    text = raw.decode("utf-8", "replace")
    if text.lstrip()[:1] == "<":  # HTML/XML error page, not CSV/JSON
        print(f"⚠  fetch {url}: looks like an HTML error page, not data", file=sys.stderr)
        return None
    return {
        "text": text,
        "last_modified": headers.get("Last-Modified"),
        "etag": headers.get("ETag"),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "fetched_at_utc": _now(),
    }


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _fetch_all() -> dict[str, dict | None]:
    return {name: _fetch(url) for name, url in SOURCES.items()}


def _geofeed_rows(text: str) -> list[tuple[str, str]]:
    """(cidr, country) from an RFC8805-style geofeed CSV."""
    out = []
    for row in csv.reader(l for l in text.splitlines() if l.strip() and not l.startswith("#")):
        if row and row[0].strip():
            out.append((row[0].strip(), (row[1].strip().upper() if len(row) > 1 else "")))
    return out


def _cidr_lines(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.strip() and not l.startswith("#")]


def _as13335_prefixes(text: str) -> list[str]:
    try:
        return [p["prefix"] for p in json.loads(text)["data"]["prefixes"] if p.get("prefix")]
    except (ValueError, KeyError, TypeError):
        return []


def _sortkey(cidr: str) -> tuple[int, int]:
    net = ipaddress.ip_network(cidr, strict=False)
    return (net.version, int(net.network_address))


def _prefix(cidr: str):
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return None
    return net.version, int(net.network_address), int(net.broadcast_address)


# --------------------------------------------------------------------------- #
# Builders (pure functions over the fetched `raw` dict)
# --------------------------------------------------------------------------- #
def _sources(raw: dict) -> dict:
    """Parsed logical sources A/B/C/D, or None if any required one is missing/empty."""
    for k in SOURCES:
        if raw.get(k) is None:
            return None
    geo = _geofeed_rows(raw["cf_geofeed"]["text"])
    apple = _geofeed_rows(raw["apple_relay"]["text"])
    cf_proxy = _cidr_lines(raw["cf_proxy_v4"]["text"]) + _cidr_lines(raw["cf_proxy_v6"]["text"])
    d = _as13335_prefixes(raw["as13335"]["text"])
    if not geo or not apple or not cf_proxy or not d:
        return None
    return {"cf_geofeed": geo, "apple_relay": apple, "cf_proxy": cf_proxy, "as13335": d}


def build_egress(src: dict) -> list[dict]:
    """Classified privacy-egress rows (the 4 context classes)."""
    apple, geo, cf_proxy = src["apple_relay"], src["cf_geofeed"], src["cf_proxy"]
    cf_all = RangeSet.of(c for c, _ in geo) | RangeSet.of(cf_proxy)     # A ∪ C
    b_all = RangeSet.of(c for c, _ in apple)                           # B
    cf_ends = {v: [e for _, e in cf_all.iv[v]] for v in (4, 6)}
    b_ends = {v: [e for _, e in b_all.iv[v]] for v in (4, 6)}

    groups: dict[tuple, list[tuple[int, int]]] = defaultdict(list)
    for cidr, cc in apple:                         # split Apple at the Cloudflare boundary
        pfx = _prefix(cidr)
        if pfx is None:
            continue
        v, lo, hi = pfx
        inside, outside = _split(lo, hi, cf_all.iv[v], cf_ends[v])
        groups[("CF_APPLE_RELAY", cc, v)].extend(inside)
        groups[("APPLE_PRIVATE_RELAY", cc, v)].extend(outside)
    for cidr, cc in geo:                           # A − B
        pfx = _prefix(cidr)
        if pfx is None:
            continue
        v, lo, hi = pfx
        groups[("CF_GEOFEED_RESIDUAL", cc, v)].extend(_split(lo, hi, b_all.iv[v], b_ends[v])[1])
    for cidr in cf_proxy:                           # C − B
        pfx = _prefix(cidr)
        if pfx is None:
            continue
        v, lo, hi = pfx
        groups[("CF_RESIDUAL", "", v)].extend(_split(lo, hi, b_all.iv[v], b_ends[v])[1])

    rows: list[dict] = []
    for (cls, cc, v), ivs in groups.items():
        fam = ipaddress.IPv4Address if v == 4 else ipaddress.IPv6Address
        for lo, hi in RangeSet._norm(ivs):
            for net in ipaddress.summarize_address_range(fam(lo), fam(hi)):
                rows.append({"cidr": str(net), "class": cls, "country": cc,
                             "ip_version": f"v{v}", "source": SOURCE_LABEL[cls]})
    rows.sort(key=lambda r: (r["class"], r["ip_version"], _sortkey(r["cidr"])))
    return rows


def build_membership(src: dict) -> list[tuple[str, str, str, str]]:
    """Per-source origin rows (cidr, source, country, ip_version); collapsed within a source
    (and country), so the same CIDR may appear under several sources without losing membership."""
    members = {
        "cf_geofeed": src["cf_geofeed"],                       # [(cidr, cc)]
        "apple_relay": src["apple_relay"],
        "cf_proxy": [(c, "") for c in src["cf_proxy"]],
        "as13335": [(c, "") for c in src["as13335"]],
    }
    rows: list[tuple[str, str, str, str]] = []
    for source_id, items in members.items():
        by_cc: dict[str, list[str]] = defaultdict(list)
        for cidr, cc in items:
            by_cc[cc].append(cidr)
        for cc, cidrs in by_cc.items():
            rs = RangeSet.of(cidrs)
            for v in (4, 6):
                for net in rs.cidrs(v):
                    rows.append((str(net), source_id, cc, f"v{v}"))
    rows.sort(key=lambda r: (r[1], r[3], _sortkey(r[0]), r[2]))
    return rows


def _membership_csv(rows: list[tuple[str, str, str, str]]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(MEMBERSHIP_FIELDS)
    w.writerows(rows)
    return buf.getvalue().encode("utf-8")


def _family_counts(cidrs) -> tuple[int, int]:
    v4 = v6 = 0
    for c in cidrs:
        pfx = _prefix(c)
        if pfx is None:
            continue
        if pfx[0] == 4:
            v4 += 1
        else:
            v6 += 1
    return v4, v6


def _source_cidrs(src: dict, sid: str) -> list[str]:
    if sid in ("cf_geofeed", "apple_relay"):
        return [c for c, _ in src[sid]]
    return src[sid]


def build_manifest(raw: dict, src: dict, dataset_version: str, artifacts: list[dict]) -> dict:
    sources = []
    for sid, keys in LOGICAL.items():
        cidrs = _source_cidrs(src, sid)
        v4, v6 = _family_counts(cidrs)
        present = [k for k in keys if raw.get(k)]
        entry = {
            "source": sid,
            "fetched_at_utc": max((raw[k]["fetched_at_utc"] for k in present), default=None),
            "record_count": len(cidrs), "ipv4_count": v4, "ipv6_count": v6,
            "success": len(present) == len(keys),
        }
        if len(keys) == 1:
            m = raw.get(keys[0]) or {}
            entry.update({"url": SOURCES[keys[0]], "last_modified": m.get("last_modified"),
                          "etag": m.get("etag"), "sha256": m.get("sha256")})
        else:  # cf_proxy: two upstreams under one logical source
            entry["upstreams"] = [
                {"url": SOURCES[k], "sha256": raw[k]["sha256"], "last_modified": raw[k]["last_modified"],
                 "etag": raw[k]["etag"], "record_count": len(_cidr_lines(raw[k]["text"]))}
                for k in keys if raw.get(k)
            ]
        sources.append(entry)
    return {
        "schema_version": SCHEMA_VERSION,
        "dataset_version": dataset_version,
        "generated_at_utc": _now(),
        "sources": sources,
        "artifacts": artifacts,
        "note": "generated_at_utc/fetched_at_utc here move only when the data changes (this manifest "
                "is committed only on data change). For per-run freshness use privacy-status-v1.json. "
                "See docs/contracts/privacy-egress-v1.md.",
    }


def build_status(raw: dict, prev: dict | None, dataset_version: str | None, manifest_sha256: str | None) -> dict:
    """Small per-run status, committed daily even when the data is unchanged, so a consumer can
    anchor staleness on the oldest per-source last_success_at_utc."""
    now = _now()
    prev_src = {s["source"]: s for s in (prev or {}).get("sources", [])}
    sources = []
    for sid, keys in LOGICAL.items():
        ok = all(raw.get(k) is not None for k in keys)
        if ok:
            sha = raw[keys[0]]["sha256"] if len(keys) == 1 else [raw[k]["sha256"] for k in keys]
            last_success = now
        else:
            sha = prev_src.get(sid, {}).get("sha256")
            last_success = prev_src.get(sid, {}).get("last_success_at_utc")
        sources.append({"source": sid, "last_attempt_at_utc": now,
                        "last_success_at_utc": last_success, "success": ok, "sha256": sha})
    return {
        "schema_version": SCHEMA_VERSION,
        "checked_at_utc": now,
        "dataset_version": dataset_version,
        "manifest_sha256": manifest_sha256,
        "sources": sources,
    }


def _artifact(path: Path, data: bytes, row_count: int, compression: str) -> dict:
    return {
        "path": str(path.relative_to(ROOT)),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size_bytes": len(data),
        "row_count": row_count,
        "compression": compression,
    }


def _drop_detected(src: dict) -> bool:
    """Abnormal shrink vs the last committed manifest (keep old output if so)."""
    if not OUT_MANIFEST.exists():
        return False
    try:
        prev = {s["source_id"]: s.get("record_count", 0) for s in json.loads(OUT_MANIFEST.read_text())["sources"]}
    except (ValueError, KeyError):
        return False
    now = {"cf_geofeed": len(src["cf_geofeed"]), "apple_relay": len(src["apple_relay"]),
           "cf_proxy": len(src["cf_proxy"]), "as13335": len(src["as13335"])}
    for sid, n in now.items():
        p = prev.get(sid, 0)
        if p and n < p * MIN_RECORD_FRACTION:
            print(f"⚠  {sid} shrank {p} -> {n} (< {MIN_RECORD_FRACTION:.0%}) — keeping previous output", file=sys.stderr)
            return True
    return False


# --------------------------------------------------------------------------- #
def _egress_csv(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDNAMES)
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue().encode("utf-8")


def collect() -> list[dict] | None:
    """Classified privacy-egress rows, fetching live. (Kept for the egress artifact + tests.)"""
    src = _sources(_fetch_all())
    if src is None:
        print("⚠  required source(s) unavailable — keeping previous output", file=sys.stderr)
        return None
    return build_egress(src)


def _prev_dataset_version() -> str | None:
    """dataset_version recorded in the on-disk manifest, or None if absent/corrupt."""
    if OUT_MANIFEST.exists():
        try:
            return json.loads(OUT_MANIFEST.read_text()).get("dataset_version")
        except ValueError:
            pass
    return None


def _data_changed(egress_bytes: bytes, new_dv: str) -> bool:
    """Whether the published data differs from what is on disk.

    Keyed on *content* — the egress CSV text and the membership `dataset_version`
    (sha256 of the normalized membership CSV) — both reproducible across platforms.
    Deliberately NOT keyed on the membership `.gz` bytes: gzip container bytes are
    not reproducible across zlib builds, so a byte comparison would report a change
    (and commit a redundant refresh) when the underlying data is identical.
    """
    return (not OUT_ALL.exists() or OUT_ALL.read_bytes() != egress_bytes
            or not OUT_MEMBERSHIP.exists() or not OUT_MANIFEST.exists()
            or _prev_dataset_version() != new_dv)


def main() -> None:
    ap = argparse.ArgumentParser(description="Collect public privacy / shared-egress ranges")
    ap.add_argument("--dry-run", action="store_true", help="print counts, write nothing")
    args = ap.parse_args()

    raw = _fetch_all()
    src = _sources(raw)
    ok = src is not None and not _drop_detected(src)

    egress = kr = membership = None
    new_dv = None
    if src is not None:
        egress = build_egress(src)
        kr = [r for r in egress if r["country"] == "KR"]
        membership = build_membership(src)
        new_dv = hashlib.sha256(_membership_csv(membership)).hexdigest()
        print(f"🛰  egress {len(egress)} ({dict(Counter(r['class'] for r in egress))}); KR {len(kr)}; "
              f"membership {len(membership)}; dataset {new_dv[:12]}")
    else:
        print("⚠  required source(s) unavailable/invalid — keeping previous output", file=sys.stderr)

    if args.dry_run:
        sys.exit(0 if ok else 2)

    OUT_STATUS.parent.mkdir(parents=True, exist_ok=True)
    prev_status = json.loads(OUT_STATUS.read_text()) if OUT_STATUS.exists() else None

    if ok:
        egress_bytes = _egress_csv(egress)
        kr_bytes = _egress_csv(kr)
        data_changed = _data_changed(egress_bytes, new_dv)
        if data_changed:
            gz = gzip.compress(_membership_csv(membership), compresslevel=9, mtime=0)  # deterministic container
            OUT_ALL.write_bytes(egress_bytes)
            OUT_KR.write_bytes(kr_bytes)
            OUT_MEMBERSHIP.write_bytes(gz)
            artifacts = [_artifact(OUT_ALL, egress_bytes, len(egress), "none"),
                         _artifact(OUT_KR, kr_bytes, len(kr), "none"),
                         _artifact(OUT_MEMBERSHIP, gz, len(membership), "gzip")]
            OUT_MANIFEST.write_text(json.dumps(build_manifest(raw, src, new_dv, artifacts),
                                               indent=1, ensure_ascii=False) + "\n")
            print(f"✅ data changed — wrote egress/kr/membership + manifest (dataset {new_dv[:12]})")
        else:
            print(f"= data unchanged (dataset {new_dv[:12]}) — data/manifest kept")
        dataset_version = new_dv
    else:
        dataset_version = _prev_dataset_version()

    manifest_sha256 = hashlib.sha256(OUT_MANIFEST.read_bytes()).hexdigest() if OUT_MANIFEST.exists() else None
    status = build_status(raw, prev_status, dataset_version, manifest_sha256)
    OUT_STATUS.write_text(json.dumps(status, indent=1, ensure_ascii=False) + "\n")
    good = [s["source"] for s in status["sources"] if s["success"]]
    print(f"status written (success {len(good)}/4: {good})")
    sys.exit(0 if ok else 2)


if __name__ == "__main__":
    main()
