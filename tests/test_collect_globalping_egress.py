"""Globalping relay-egress collector contract.

Planning, parsing, and merging are tested offline with synthetic probes and
measurements. The isolation tests read the real repository files: relay-egress
rows are context and must never leak into detection outputs.
"""

from __future__ import annotations

import csv
from collections import Counter
from pathlib import Path

import collect_globalping_egress as gp

ROOT = Path(__file__).resolve().parent.parent


def _probe(country: str, city: str, asn: int, tags: list[str]) -> dict:
    return {"location": {"country": country, "city": city, "asn": asn}, "tags": tags}


def _row(ip: str, country: str, **overrides) -> dict:
    row = {name: "" for name in gp.FIELDNAMES}
    row.update({"ip": ip, "country": country, "city": "Seoul", "asn": "AS4766"}, **overrides)
    return row


def test_network_type_and_adopted_by():
    tags = ["eyeball-network", "u-jaegwon", "u-jaegwon:SKBroadband", "u-alice"]
    assert gp.network_type(tags) == "eyeball"
    assert gp.network_type(["datacenter-network"]) == "datacenter"
    assert gp.network_type([]) == "unknown"
    assert gp.adopted_by(tags) == "alice;jaegwon"


def test_plan_groups_filters_country_and_eyeball():
    probes = [
        _probe("KR", "Seoul", 4766, ["eyeball-network"]),
        _probe("KR", "Seoul", 4766, ["eyeball-network"]),
        _probe("KR", "Seoul", 31898, ["datacenter-network"]),
        _probe("JP", "Tokyo", 2516, ["eyeball-network"]),
    ]
    assert gp.plan_groups(probes, {"KR"}, False) == Counter({("KR", "Seoul", 4766): 2, ("KR", "Seoul", 31898): 1})
    assert gp.plan_groups(probes, {"KR"}, True) == Counter({("KR", "Seoul", 4766): 2})
    assert sum(gp.plan_groups(probes, None, False).values()) == 4


def test_batch_locations_respects_cap_and_splits_large_groups():
    groups = Counter({("US", "Ashburn", 16509): 120, ("KR", "Seoul", 4766): 30, ("KR", "Suwon", 4766): 25})
    batches = gp.batch_locations(groups, cap=50)
    for batch in batches:
        assert sum(loc["limit"] for loc in batch) <= 50
    covered = Counter()
    for batch in batches:
        for loc in batch:
            covered[(loc["country"], loc["city"], loc["asn"])] += loc["limit"]
    assert covered == groups


def test_parse_trace_ip():
    body = "fl=123\nh=1.1.1.1\nip=121.141.126.21\nts=1\nloc=KR\n"
    assert gp.parse_trace_ip(body) == "121.141.126.21"
    assert gp.parse_trace_ip("") is None
    assert gp.parse_trace_ip(None) is None


def test_rows_from_measurement_skips_failed_results():
    measurement = {
        "id": "m1",
        "results": [
            {
                "probe": {"asn": 4766, "network": "Korea Telecom", "country": "KR", "city": "Seoul",
                          "tags": ["eyeball-network", "u-Royna2544"]},
                "result": {"rawBody": "ip=121.141.126.21\n"},
            },
            {
                "probe": {"asn": 9318, "network": "SK Broadband", "country": "KR", "city": "Seoul", "tags": []},
                "result": {"rawBody": None, "status": "failed"},
            },
        ],
    }
    rows = gp.rows_from_measurement(measurement, "2026-12-16T00:00:00Z")
    assert rows == [
        {
            "ip": "121.141.126.21", "asn": "AS4766", "network": "Korea Telecom", "country": "KR",
            "city": "Seoul", "network_type": "eyeball", "adopted_by": "Royna2544",
            "observed_at": "2026-12-16T00:00:00Z", "measurement_id": "m1", "source": gp.SOURCE,
        }
    ]


def test_merge_rows_replaces_refreshed_groups_and_prunes():
    existing = [
        _row("1.1.1.10", "KR", observed_at="2026-12-01T00:00:00Z"),  # same group, IP rotated
        _row("2.2.2.20", "JP", city="Tokyo", asn="AS2516", observed_at="2026-12-10T00:00:00Z"),
        _row("3.3.3.30", "DE", city="Berlin", asn="AS3320", observed_at="2026-10-01T00:00:00Z"),  # gone
    ]
    fresh = [_row("1.1.1.11", "KR", observed_at="2026-12-16T00:00:00Z")]
    merged = gp.merge_rows(existing, fresh, prune_before="2026-11-16T00:00:00Z")
    assert {r["ip"] for r in merged} == {"1.1.1.11", "2.2.2.20"}
    assert {r["ip"] for r in gp.merge_rows(existing, [], "")} == {"1.1.1.10", "2.2.2.20", "3.3.3.30"}


def test_due_groups_orders_residential_unseen_then_oldest():
    kt, oci, jp, de = ("KR", "Seoul", 4766), ("KR", "Seoul", 31898), ("JP", "Tokyo", 2516), ("DE", "Berlin", 3320)
    groups = Counter({kt: 2, oci: 1, jp: 1, de: 1})
    existing = [
        _row("1.1.1.10", "KR", observed_at="2026-12-15T00:00:00Z"),  # kt: 1 fresh of 2 -> due
        _row("9.9.9.90", "KR", asn="AS31898", observed_at="2026-12-15T00:00:00Z"),  # oci fresh -> not due
        _row("2.2.2.20", "JP", city="Tokyo", asn="AS2516", observed_at="2026-12-01T00:00:00Z"),  # stale -> due
    ]
    due = gp.due_groups(groups, existing, stale_before="2026-12-09T00:00:00Z", eyeball={kt, jp})
    assert due == [(jp, 1), (kt, 2), (de, 1)]


def test_batch_locations_keeps_priority_order():
    batches = gp.batch_locations([(("JP", "Tokyo", 2516), 1), (("AZ", "Baku", 1), 1)])
    assert [loc["country"] for loc in batches[0]] == ["JP", "AZ"]


def test_committed_csv_has_expected_header():
    path = ROOT / "data" / "relay" / "globalping-egress.csv"
    with open(path, newline="", encoding="utf-8") as handle:
        assert csv.DictReader(handle).fieldnames == gp.FIELDNAMES


def test_relay_egress_ips_stay_out_of_detection_outputs():
    with open(ROOT / "data" / "relay" / "globalping-egress.csv", newline="", encoding="utf-8") as handle:
        relay_ips = {row["ip"] for row in csv.DictReader(handle)}
    assert relay_ips
    detection_files = list((ROOT / "generated" / "detection").glob("*.csv"))
    detection_files += list((ROOT / "queries" / "sigma").glob("*.yml"))
    detection_files += list((ROOT / "queries" / "logpresso").glob("*.logpresso"))
    detection_files += list((ROOT / "queries" / "manual").rglob("*.*"))
    for path in detection_files:
        text = path.read_text(encoding="utf-8")
        leaked = [ip for ip in relay_ips if f"'{ip}'" in text or f'"{ip}"' in text or f"{ip}," in text]
        assert not leaked, f"relay-egress IPs leaked into {path.relative_to(ROOT)}: {leaked[:3]}"


def test_manual_rules_match_probe_user_agent():
    sigma = (ROOT / "queries" / "manual" / "sigma" / "globalping-probe-useragent.yml").read_text(encoding="utf-8")
    logpresso = (ROOT / "queries" / "manual" / "logpresso" / "globalping-probe-useragent.logpresso").read_text(
        encoding="utf-8"
    )
    assert "cs-user-agent|startswith: 'globalping probe'" in sigma
    assert '"globalping probe*"' in logpresso
