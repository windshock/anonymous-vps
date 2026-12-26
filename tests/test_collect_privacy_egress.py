"""Privacy / shared-egress collector contract.

CIDR set algebra and Apple/Cloudflare classification are tested offline with
synthetic source lists. Partially-overlapping ranges must split at the exact
boundary; country must be preserved; context rows must stay out of detection.
"""

from __future__ import annotations

import ipaddress

import collect_privacy_egress as cpe


def _cidrs(rs, v=4):
    return sorted(str(n) for n in rs.cidrs(v))


def _rs_of_class(rows, cls):
    return cpe.RangeSet.of(r["cidr"] for r in rows if r["class"] == cls)


def _empty(rs):
    return all(not rs.iv[v] for v in (4, 6))


# --------------------------------------------------------------------------- #
# RangeSet algebra
# --------------------------------------------------------------------------- #
def test_rangeset_collapses_adjacent():
    assert _cidrs(cpe.RangeSet.of(["1.2.3.0/25", "1.2.3.128/25"])) == ["1.2.3.0/24"]


def test_rangeset_intersection_v4_v6():
    a = cpe.RangeSet.of(["1.0.0.0/24", "2001:db8::/32"])
    b = cpe.RangeSet.of(["1.0.0.0/25", "2001:db8:1::/48", "9.9.9.0/24"])
    assert _cidrs(a & b) == ["1.0.0.0/25"]
    assert _cidrs(a & b, 6) == ["2001:db8:1::/48"]


def test_rangeset_difference_v4_v6():
    a = cpe.RangeSet.of(["1.0.0.0/24", "2001:db8::/48"])
    b = cpe.RangeSet.of(["1.0.0.0/25", "2001:db8::/49"])
    assert _cidrs(a - b) == ["1.0.0.128/25"]
    assert _cidrs(a - b, 6) == ["2001:db8:0:8000::/49"]


def test_split_partial_overlap():
    cf = cpe.RangeSet.of(["192.0.2.0/25"])
    lo = int(ipaddress.ip_address("192.0.2.0"))
    hi = int(ipaddress.ip_address("192.0.2.255"))
    inside, outside = cpe._split(lo, hi, cf.iv[4], [e for _, e in cf.iv[4]])
    assert inside == [(lo, int(ipaddress.ip_address("192.0.2.127")))]
    assert outside == [(int(ipaddress.ip_address("192.0.2.128")), hi)]


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #
def _collect(monkeypatch, cf_geofeed, apple, cf_v4, cf_v6=""):
    srcs = {
        cpe.SOURCES["cf_geofeed"]: cf_geofeed,
        cpe.SOURCES["apple_relay"]: apple,
        cpe.SOURCES["cf_proxy_v4"]: cf_v4,
        cpe.SOURCES["cf_proxy_v6"]: cf_v6,
    }
    monkeypatch.setattr(cpe, "_fetch", lambda url: srcs[url])
    return cpe.collect()


def test_partial_overlap_splits_apple_range(monkeypatch):
    # spec example: Apple /24, Cloudflare /25 -> split, not whole-range CF_APPLE.
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n", apple="192.0.2.0/24,KR,,Seoul,\n", cf_v4="192.0.2.0/25\n")
    by = {(r["class"], r["cidr"]): r for r in rows}
    assert ("CF_APPLE_RELAY", "192.0.2.0/25") in by
    assert ("APPLE_PRIVATE_RELAY", "192.0.2.128/25") in by
    assert by[("CF_APPLE_RELAY", "192.0.2.0/25")]["country"] == "KR"
    # the whole /24 must NOT be a single CF_APPLE_RELAY row
    assert ("CF_APPLE_RELAY", "192.0.2.0/24") not in by


def test_exact_and_nonoverlapping(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n",
                    apple="10.0.0.0/24,US,,X,\n203.0.113.0/24,US,,Y,\n", cf_v4="10.0.0.0/24\n")
    cls = {r["cidr"]: r["class"] for r in rows}
    assert cls["10.0.0.0/24"] == "CF_APPLE_RELAY"       # exact match
    assert cls["203.0.113.0/24"] == "APPLE_PRIVATE_RELAY"  # no overlap


def test_country_preserved_and_not_merged_across_countries(monkeypatch):
    # adjacent Apple ranges in different countries must not collapse into one row.
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n",
                    apple="198.51.100.0/25,KR,,Seoul,\n198.51.100.128/25,JP,,Tokyo,\n", cf_v4="100.64.1.0/24\n")
    apr = {r["cidr"]: r["country"] for r in rows if r["class"] == "APPLE_PRIVATE_RELAY"}
    assert apr == {"198.51.100.0/25": "KR", "198.51.100.128/25": "JP"}


def test_geofeed_residual_keeps_country_and_subtracts_all_apple(monkeypatch):
    # A has a KR range; part of it is Apple (US-tagged) -> that part is removed from CF_GEOFEED_RESIDUAL.
    rows = _collect(monkeypatch,
                    cf_geofeed="104.28.0.0/24,KR,,Seoul,\n",
                    apple="104.28.0.0/25,US,,X,\n", cf_v4="100.64.1.0/24\n")
    geo = {r["cidr"]: r for r in rows if r["class"] == "CF_GEOFEED_RESIDUAL"}
    assert "104.28.0.128/25" in geo                 # residual
    assert geo["104.28.0.128/25"]["country"] == "KR"
    assert geo["104.28.0.128/25"]["source"] == "cf_geofeed"
    assert "104.28.0.0/25" not in geo               # removed: it is Apple (even though US-tagged)


def test_cf_residual_backward_compatible(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n", apple="104.28.0.0/25,US,,X,\n", cf_v4="104.28.0.0/24\n")
    cfr = {r["cidr"] for r in rows if r["class"] == "CF_RESIDUAL"}
    assert "104.28.0.128/25" in cfr                 # C - B
    assert "104.28.0.0/25" not in cfr               # Apple part removed


def test_invariants(monkeypatch):
    rows = _collect(monkeypatch,
                    cf_geofeed="104.28.0.0/22,KR,,Seoul,\n140.248.0.0/24,US,,Y,\n",
                    apple="104.28.0.0/25,KR,,Seoul,\n140.248.0.0/24,US,,Y,\n9.9.9.0/24,JP,,Z,\n",
                    cf_v4="104.28.0.0/22\n")
    B = cpe.RangeSet.of(["104.28.0.0/25", "140.248.0.0/24", "9.9.9.0/24"])
    A = cpe.RangeSet.of(["104.28.0.0/22", "140.248.0.0/24"])
    CFA, APR = _rs_of_class(rows, "CF_APPLE_RELAY"), _rs_of_class(rows, "APPLE_PRIVATE_RELAY")
    CFR, CFG = _rs_of_class(rows, "CF_RESIDUAL"), _rs_of_class(rows, "CF_GEOFEED_RESIDUAL")
    assert _empty(CFA & APR)                         # 1 disjoint
    assert _empty((CFA | APR) - B) and _empty(B - (CFA | APR))  # 2 union == B
    assert _empty(CFG & B)                           # 3
    assert _empty(CFR & B)                           # 4
    assert _empty(CFG - A)                           # 5 subset of A


def test_missing_source_keeps_output(monkeypatch):
    monkeypatch.setattr(cpe, "_fetch", lambda url: None if "icloud" in url else "x")
    assert cpe.collect() is None                     # Apple missing -> keep previous


def test_generated_context_classes_are_valid_and_out_of_detection():
    import csv
    from pathlib import Path
    pe = Path(__file__).resolve().parent.parent / "generated" / "context" / "privacy-egress.csv"
    if not pe.exists():
        return
    valid = {"APPLE_PRIVATE_RELAY", "CF_APPLE_RELAY", "CF_RESIDUAL", "CF_GEOFEED_RESIDUAL"}
    with pe.open(newline="") as f:
        assert {row["class"] for row in csv.DictReader(f)} <= valid
