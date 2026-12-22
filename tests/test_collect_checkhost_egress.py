"""Check-Host relay-egress collector contract.

Parsing and merging are tested offline with a synthetic node directory. The
isolation test reads the real repository files: relay-egress rows are context
and must never leak into detection outputs.
"""

from __future__ import annotations

import csv
from pathlib import Path

import collect_checkhost_egress as ck

ROOT = Path(__file__).resolve().parent.parent


def _nodes() -> dict:
    return {
        "at1.node.check-host.net": {"asn": "AS64457", "ip": "185.224.3.111",
                                    "location": ["at", "Austria", "Vienna"]},
        "kr1.node.check-host.net": {"asn": "AS4766", "ip": "1.2.3.4",
                                    "location": ["kr", "South Korea", "Seoul"]},
        "broken.node": {"asn": "AS1", "location": ["xx", "Nowhere", ""]},  # no ip -> skipped
    }


def test_rows_from_nodes_maps_fields_and_skips_ipless():
    rows = ck.rows_from_nodes(_nodes(), "2026-12-22T00:00:00Z")
    assert len(rows) == 2  # broken.node skipped
    by_ip = {r["ip"]: r for r in rows}
    at = by_ip["185.224.3.111"]
    assert at["asn"] == "AS64457"
    assert at["country"] == "AT"           # 2-letter, upper-cased
    assert at["city"] == "Vienna"
    assert at["network_type"] == "datacenter"
    assert at["adopted_by"] == "at1.node.check-host.net"
    assert at["network"] == "" and at["measurement_id"] == ""
    assert set(at) == set(ck.FIELDNAMES)


def test_merge_preserves_observed_at_for_unchanged_nodes():
    first = ck.rows_from_nodes(_nodes(), "2026-01-01T00:00:00Z")
    # A later run with a fresh timestamp should not re-stamp unchanged nodes.
    second = ck.rows_from_nodes(_nodes(), "2026-12-22T00:00:00Z")
    merged = ck.merge_rows(first, second, prune_before="2025-01-01T00:00:00Z")
    stamps = {r["ip"]: r["observed_at"] for r in merged}
    assert stamps["185.224.3.111"] == "2026-01-01T00:00:00Z"  # unchanged -> preserved


def test_merge_restamps_changed_node():
    first = ck.rows_from_nodes(_nodes(), "2026-01-01T00:00:00Z")
    moved = _nodes()
    moved["at1.node.check-host.net"]["location"] = ["de", "Germany", "Berlin"]  # city/country change
    second = ck.rows_from_nodes(moved, "2026-12-22T00:00:00Z")
    merged = ck.merge_rows(first, second, prune_before="2025-01-01T00:00:00Z")
    row = next(r for r in merged if r["ip"] == "185.224.3.111")
    assert row["observed_at"] == "2026-12-22T00:00:00Z"  # changed -> re-stamped
    assert row["country"] == "DE"


def test_merge_prunes_stale_absent_nodes():
    first = ck.rows_from_nodes(_nodes(), "2020-01-01T00:00:00Z")  # old
    # Next snapshot drops kr1; it is older than prune_before, so it is removed.
    fewer = {"at1.node.check-host.net": _nodes()["at1.node.check-host.net"]}
    second = ck.rows_from_nodes(fewer, "2026-12-22T00:00:00Z")
    merged = ck.merge_rows(first, second, prune_before="2026-01-01T00:00:00Z")
    assert {r["ip"] for r in merged} == {"185.224.3.111"}


def test_schema_matches_globalping_egress():
    """Both relay sets share one schema so consumers parse them identically."""
    gp_header = (ROOT / "data" / "relay" / "globalping-egress.csv").read_text().splitlines()[0]
    assert ",".join(ck.FIELDNAMES) == gp_header


def test_checkhost_rows_never_enter_detection_outputs():
    ck_file = ROOT / "data" / "relay" / "checkhost-egress.csv"
    if not ck_file.exists():
        return
    ck_ips = {r["ip"] for r in csv.DictReader(ck_file.open(newline=""))}
    for name in ("incident-iocs.csv", "high-risk-cidrs.csv"):
        path = ROOT / "generated" / "detection" / name
        det = {r.get("ioc") or r.get("cidr") for r in csv.DictReader(path.open(newline=""))}
        assert ck_ips.isdisjoint(det), f"relay-egress IP leaked into {name}"
