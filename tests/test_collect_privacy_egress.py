"""Privacy / shared-egress collector contract.

CIDR set algebra and Apple/Cloudflare classification are tested offline with
synthetic source lists. Context rows must stay out of detection outputs.
"""

from __future__ import annotations

import collect_privacy_egress as cpe


def _cidrs(rs, v=4):
    return sorted(str(n) for n in rs.cidrs(v))


def test_rangeset_collapses_adjacent():
    rs = cpe.RangeSet.of(["1.2.3.0/25", "1.2.3.128/25"])
    assert _cidrs(rs) == ["1.2.3.0/24"]


def test_rangeset_intersection():
    a = cpe.RangeSet.of(["1.0.0.0/24"])
    b = cpe.RangeSet.of(["1.0.0.0/25", "9.9.9.0/24"])
    assert _cidrs(a & b) == ["1.0.0.0/25"]


def test_rangeset_difference():
    a = cpe.RangeSet.of(["1.0.0.0/24"])
    b = cpe.RangeSet.of(["1.0.0.0/25"])
    assert _cidrs(a - b) == ["1.0.0.128/25"]


def test_overlaps():
    iv = cpe.RangeSet.of(["10.0.0.0/24", "10.0.2.0/24"]).iv[4]
    assert cpe._overlaps(iv, int(_ip("10.0.0.5")), int(_ip("10.0.0.6"))) is True
    assert cpe._overlaps(iv, int(_ip("10.0.1.0")), int(_ip("10.0.1.255"))) is False


def _ip(s):
    import ipaddress
    return ipaddress.ip_address(s)


def test_classify_apple_vs_cf(monkeypatch):
    # Apple has two prefixes: one inside Cloudflare's proxy range, one not; plus a KR one.
    sources = {
        "https://api.cloudflare.com/local-ip-ranges.csv": "104.28.28.0/24,AU,,Sydney,\n",
        "https://mask-api.icloud.com/egress-ip-ranges.csv":
            "104.28.28.0/27,AU,,Sydney,\n140.248.0.0/31,US,,Cupertino,\n140.248.29.0/29,KR,,Seoul,\n",
        "https://www.cloudflare.com/ips-v4": "104.28.28.0/22\n",
        "https://www.cloudflare.com/ips-v6": "",
    }
    monkeypatch.setattr(cpe, "_fetch", lambda url: sources.get(url, ""))
    rows = cpe.collect()
    by = {r["cidr"]: r for r in rows}
    assert by["104.28.28.0/27"]["class"] == "CF_APPLE_RELAY"       # inside CF proxy range
    assert by["140.248.0.0/31"]["class"] == "APPLE_PRIVATE_RELAY"  # Apple only
    assert by["140.248.29.0/29"]["country"] == "KR"
    # CF's own proxy range (minus Apple) shows up as CF_RESIDUAL
    assert any(r["class"] == "CF_RESIDUAL" for r in rows)


def test_missing_source_keeps_output(monkeypatch):
    monkeypatch.setattr(cpe, "_fetch", lambda url: None)  # all sources down
    assert cpe.collect() is None


def test_generated_context_is_not_in_detection_outputs():
    import csv
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    pe = root / "generated" / "context" / "privacy-egress.csv"
    if not pe.exists():
        return
    valid = {"APPLE_PRIVATE_RELAY", "CF_APPLE_RELAY", "CF_RESIDUAL"}
    with pe.open(newline="") as f:
        classes = {row["class"] for row in csv.DictReader(f)}
    assert classes <= valid, classes
