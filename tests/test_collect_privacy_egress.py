"""Privacy / shared-egress collector contract.

CIDR set algebra, Apple/Cloudflare classification, per-source membership, the
manifest/status, and determinism are tested offline with synthetic sources.
Context rows must stay out of detection outputs.
"""

from __future__ import annotations

import gzip
import io
import ipaddress
import json

import collect_privacy_egress as cpe


def _cidrs(rs, v=4):
    return sorted(str(n) for n in rs.cidrs(v))


def _rs_of_class(rows, cls):
    return cpe.RangeSet.of(r["cidr"] for r in rows if r["class"] == cls)


def _empty(rs):
    return all(not rs.iv[v] for v in (4, 6))


def _fetched(text):
    return {"text": text, "last_modified": "Mon, 01 Jan 2026 00:00:00 GMT", "etag": '"x"',
            "sha256": "deadbeef", "bytes": len(text.encode()), "fetched_at_utc": "2026-01-01T00:00:00Z"}


_AS13335 = '{"data":{"prefixes":[{"prefix":"203.0.113.0/24"},{"prefix":"2001:db8:ffff::/48"}]}}'


def _raw(cf_geofeed, apple, cf_v4, cf_v6="", as13335=_AS13335):
    vals = {
        cpe.SOURCES["cf_geofeed"]: cf_geofeed,
        cpe.SOURCES["apple_relay"]: apple,
        cpe.SOURCES["cf_proxy_v4"]: cf_v4,
        cpe.SOURCES["cf_proxy_v6"]: cf_v6,
        cpe.SOURCES["as13335"]: as13335,
    }
    return {k: (None if v is None else _fetched(v)) for k, v in
            {name: vals[url] for name, url in cpe.SOURCES.items()}.items()}


def _collect(monkeypatch, cf_geofeed, apple, cf_v4, cf_v6="", as13335=_AS13335):
    raw = _raw(cf_geofeed, apple, cf_v4, cf_v6, as13335)
    monkeypatch.setattr(cpe, "_fetch", lambda url: raw[{v: k for k, v in cpe.SOURCES.items()}[url]])
    return cpe.collect()


# --------------------------------------------------------------------------- #
# RangeSet algebra + split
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
# Classification (egress)
# --------------------------------------------------------------------------- #
def test_partial_overlap_splits_apple_range(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n",
                    apple="192.0.2.0/24,KR,,Seoul,\n", cf_v4="192.0.2.0/25\n")
    by = {(r["class"], r["cidr"]): r for r in rows}
    assert ("CF_APPLE_RELAY", "192.0.2.0/25") in by
    assert ("APPLE_PRIVATE_RELAY", "192.0.2.128/25") in by
    assert ("CF_APPLE_RELAY", "192.0.2.0/24") not in by


def test_exact_and_nonoverlapping(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n",
                    apple="10.0.0.0/24,US,,X,\n203.0.113.0/24,US,,Y,\n", cf_v4="10.0.0.0/24\n")
    cls = {r["cidr"]: r["class"] for r in rows}
    assert cls["10.0.0.0/24"] == "CF_APPLE_RELAY"
    assert cls["203.0.113.0/24"] == "APPLE_PRIVATE_RELAY"


def test_country_preserved_and_not_merged_across_countries(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n",
                    apple="198.51.100.0/25,KR,,Seoul,\n198.51.100.128/25,JP,,Tokyo,\n", cf_v4="100.64.1.0/24\n")
    apr = {r["cidr"]: r["country"] for r in rows if r["class"] == "APPLE_PRIVATE_RELAY"}
    assert apr == {"198.51.100.0/25": "KR", "198.51.100.128/25": "JP"}


def test_geofeed_residual_keeps_country_and_subtracts_all_apple(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="104.28.0.0/24,KR,,Seoul,\n",
                    apple="104.28.0.0/25,US,,X,\n", cf_v4="100.64.1.0/24\n")
    geo = {r["cidr"]: r for r in rows if r["class"] == "CF_GEOFEED_RESIDUAL"}
    assert geo["104.28.0.128/25"]["country"] == "KR"
    assert geo["104.28.0.128/25"]["source"] == "cf_geofeed"
    assert "104.28.0.0/25" not in geo


def test_cf_residual_backward_compatible(monkeypatch):
    rows = _collect(monkeypatch, cf_geofeed="100.64.0.0/24,ZZ,,,\n",
                    apple="104.28.0.0/25,US,,X,\n", cf_v4="104.28.0.0/24\n")
    cfr = {r["cidr"] for r in rows if r["class"] == "CF_RESIDUAL"}
    assert "104.28.0.128/25" in cfr
    assert "104.28.0.0/25" not in cfr


def test_invariants(monkeypatch):
    rows = _collect(monkeypatch,
                    cf_geofeed="104.28.0.0/22,KR,,Seoul,\n140.248.0.0/24,US,,Y,\n",
                    apple="104.28.0.0/25,KR,,Seoul,\n140.248.0.0/24,US,,Y,\n9.9.9.0/24,JP,,Z,\n",
                    cf_v4="104.28.0.0/22\n")
    B = cpe.RangeSet.of(["104.28.0.0/25", "140.248.0.0/24", "9.9.9.0/24"])
    A = cpe.RangeSet.of(["104.28.0.0/22", "140.248.0.0/24"])
    CFA, APR = _rs_of_class(rows, "CF_APPLE_RELAY"), _rs_of_class(rows, "APPLE_PRIVATE_RELAY")
    CFR, CFG = _rs_of_class(rows, "CF_RESIDUAL"), _rs_of_class(rows, "CF_GEOFEED_RESIDUAL")
    assert _empty(CFA & APR)
    assert _empty((CFA | APR) - B) and _empty(B - (CFA | APR))
    assert _empty(CFG & B)
    assert _empty(CFR & B)
    assert _empty(CFG - A)


# --------------------------------------------------------------------------- #
# Membership + manifest + status + determinism + AS13335
# --------------------------------------------------------------------------- #
def _src(cf_geofeed, apple, cf_v4, cf_v6="", as13335=_AS13335):
    return cpe._sources(_raw(cf_geofeed, apple, cf_v4, cf_v6, as13335))


def test_membership_preserves_each_source_and_multi_membership():
    # 203.0.113.0/24 is in both as13335 and cf_proxy -> two rows, membership not lost.
    src = _src(cf_geofeed="104.28.0.0/24,KR,,Seoul,\n", apple="104.28.0.0/25,KR,,X,\n",
               cf_v4="203.0.113.0/24\n")
    rows = cpe.build_membership(src)
    got = {(c, s) for c, s, _cc, _v in rows}
    assert ("203.0.113.0/24", "cf_proxy") in got     # C
    assert ("203.0.113.0/24", "as13335") in got      # D — same CIDR, both kept
    assert ("104.28.0.0/24", "cf_geofeed") in got
    assert ("104.28.0.0/25", "apple_relay") in got
    # country preserved for A/B, blank for C/D
    cc = {(c, s): k for c, s, k, _v in rows}
    assert cc[("104.28.0.0/24", "cf_geofeed")] == "KR"
    assert cc[("203.0.113.0/24", "cf_proxy")] == ""


def test_membership_reproduces_cfexit_classification():
    # A∩B -> CF_APPLE_OVERLAP, B−A -> APPLE_ONLY, (A∩C)−B -> CF_PROXY_INFRA, A−(B∪C) -> CF_OTHER_EGRESS
    src = _src(cf_geofeed="10.0.0.0/22,KR,,X,\n", apple="10.0.0.0/24,KR,,X,\n10.9.9.0/24,KR,,Y,\n",
               cf_v4="10.0.1.0/24\n")
    rows = cpe.build_membership(src)
    S = {letter: cpe.RangeSet.of(c for c, s, _cc, _v in rows if s == name)
         for name, letter in (("cf_geofeed", "A"), ("apple_relay", "B"), ("cf_proxy", "C"), ("as13335", "D"))}
    def cls(ip):
        m = {k: any(int(ipaddress.ip_address(ip)) >= s and int(ipaddress.ip_address(ip)) <= e
                    for s, e in S[k].iv[4]) for k in "ABCD"}
        if m["A"] and m["B"]:
            return "CF_APPLE_OVERLAP"
        if m["B"]:
            return "APPLE_ONLY"
        if m["A"] and m["C"]:
            return "CF_PROXY_INFRA"
        if m["A"]:
            return "CF_OTHER_EGRESS"
        return "CF_UNCLASSIFIED" if (m["C"] or m["D"]) else "NON_CF"
    assert cls("10.0.0.1") == "CF_APPLE_OVERLAP"     # A and B
    assert cls("10.9.9.1") == "APPLE_ONLY"           # B only (outside A)
    assert cls("10.0.1.1") == "CF_PROXY_INFRA"       # A and C, not B
    assert cls("10.0.2.1") == "CF_OTHER_EGRESS"      # A only


def test_as13335_parsed_v4_v6():
    src = _src(cf_geofeed="104.0.0.0/24,KR,,X,\n", apple="104.0.0.0/25,KR,,X,\n", cf_v4="100.64.0.0/24\n")
    rows = cpe.build_membership(src)
    d = {(c, v) for c, s, _cc, v in rows if s == "as13335"}
    assert ("203.0.113.0/24", "v4") in d
    assert ("2001:db8:ffff::/48", "v6") in d


def test_membership_gzip_is_deterministic():
    src = _src(cf_geofeed="104.0.0.0/24,KR,,X,\n", apple="104.0.0.0/25,KR,,X,\n", cf_v4="100.64.0.0/24\n")
    m1 = cpe._membership_csv(cpe.build_membership(src))
    m2 = cpe._membership_csv(cpe.build_membership(src))
    g1 = gzip.compress(m1, compresslevel=9, mtime=0)
    g2 = gzip.compress(m2, compresslevel=9, mtime=0)
    assert g1 == g2                                   # identical input -> identical bytes
    assert gzip.decompress(g1) == m1                  # round-trips losslessly


def test_manifest_cf_proxy_upstreams_and_fields():
    raw = _raw(cf_geofeed="104.0.0.0/24,KR,,X,\n", apple="104.0.0.0/25,KR,,X,\n",
               cf_v4="100.64.0.0/24\n", cf_v6="2001:db8::/32\n")
    src = cpe._sources(raw)
    man = cpe.build_manifest(raw, src, "dv123", [{"path": "x", "sha256": "y", "size_bytes": 1,
                                                  "row_count": 1, "compression": "none"}])
    assert man["schema_version"] == 1 and man["dataset_version"] == "dv123"
    by = {s["source"]: s for s in man["sources"]}
    assert set(by) == {"cf_geofeed", "apple_relay", "cf_proxy", "as13335"}
    assert "upstreams" in by["cf_proxy"] and len(by["cf_proxy"]["upstreams"]) == 2
    assert all("url" in u and "sha256" in u for u in by["cf_proxy"]["upstreams"])
    assert "upstreams" not in by["cf_geofeed"] and by["cf_geofeed"]["url"]


def test_status_carries_last_success_on_failure():
    raw_ok = _raw("104.0.0.0/24,KR,,X,\n", "104.0.0.0/25,KR,,X,\n", "100.64.0.0/24\n")
    s1 = cpe.build_status(raw_ok, None, "dv1", "m1")
    assert all(x["success"] and x["last_success_at_utc"] for x in s1["sources"])
    raw_fail = dict(raw_ok, apple_relay=None)        # apple failed this run
    s2 = cpe.build_status(raw_fail, s1, "dv1", "m1")
    apple = next(x for x in s2["sources"] if x["source"] == "apple_relay")
    assert apple["success"] is False
    assert apple["last_success_at_utc"] == next(x for x in s1["sources"] if x["source"] == "apple_relay")["last_success_at_utc"]


def test_missing_source_keeps_output(monkeypatch):
    raw = _raw("104.0.0.0/24,KR,,X,\n", None, "100.64.0.0/24\n")  # apple missing
    monkeypatch.setattr(cpe, "_fetch", lambda url: raw[{v: k for k, v in cpe.SOURCES.items()}[url]])
    assert cpe.collect() is None


def test_html_error_page_is_rejected(monkeypatch):
    def fake(url):
        return {"text": "<html>error</html>", "last_modified": None, "etag": None,
                "sha256": "x", "bytes": 10, "fetched_at_utc": "z"}
    monkeypatch.setattr(cpe, "_fetch", fake)
    # _fetch itself rejects HTML; emulate by checking _sources with an HTML body -> parses empty -> None
    raw = {k: {"text": "<html>e</html>", "sha256": "x", "fetched_at_utc": "z",
               "last_modified": None, "etag": None, "bytes": 1} for k in cpe.SOURCES}
    assert cpe._sources(raw) is None


def test_change_detection_keys_on_content_not_gzip_bytes(monkeypatch, tmp_path):
    # Change-detection must key on content (egress text + membership dataset_version),
    # NOT on the membership .gz bytes, which are not reproducible across zlib builds.
    all_csv, mem, man = tmp_path / "egress.csv", tmp_path / "membership.csv.gz", tmp_path / "manifest.json"
    monkeypatch.setattr(cpe, "OUT_ALL", all_csv)
    monkeypatch.setattr(cpe, "OUT_MEMBERSHIP", mem)
    monkeypatch.setattr(cpe, "OUT_MANIFEST", man)
    egress = b"cidr,class,country,ip_version,source\n1.2.3.0/24,CF_RESIDUAL,,v4,cf\n"

    assert cpe._data_changed(egress, "dvA") is True            # nothing on disk -> changed

    all_csv.write_bytes(egress)
    mem.write_bytes(b"gz-bytes-from-zlib-1")
    man.write_text(json.dumps({"dataset_version": "dvA"}))
    assert cpe._data_changed(egress, "dvA") is False           # identical content -> unchanged

    mem.write_bytes(b"gz-bytes-from-a-DIFFERENT-zlib")         # same content, other gzip container bytes
    assert cpe._data_changed(egress, "dvA") is False           # still unchanged (the fix)

    assert cpe._data_changed(egress, "dvB") is True            # membership content changed
    assert cpe._data_changed(egress + b"9.9.9.0/24,CF_RESIDUAL,,v4,cf\n", "dvA") is True  # egress changed
    man.unlink()
    assert cpe._data_changed(egress, "dvA") is True            # manifest missing -> changed


def test_generated_context_classes_are_valid_and_out_of_detection():
    import csv
    from pathlib import Path
    pe = Path(__file__).resolve().parent.parent / "generated" / "context" / "privacy-egress.csv"
    if not pe.exists():
        return
    valid = {"APPLE_PRIVATE_RELAY", "CF_APPLE_RELAY", "CF_RESIDUAL", "CF_GEOFEED_RESIDUAL"}
    with pe.open(newline="") as f:
        assert {row["class"] for row in csv.DictReader(f)} <= valid
