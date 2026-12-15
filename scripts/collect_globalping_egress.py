#!/usr/bin/env python3
"""
collect_globalping_egress.py — Observe the public egress IPs of Globalping probes.

Globalping (https://globalping.io, run by jsDelivr) lets anyone send GET / HEAD /
OPTIONS HTTP requests from thousands of volunteer-hosted probes, many of them on
residential (eyeball) lines. Traffic leaves from the probe host's own public IP,
so a requester can borrow those IPs as egress. The probe list API does not expose
IPs, so this script observes them: it runs HTTP measurements from every probe to
Cloudflare's trace endpoint (https://1.1.1.1/cdn-cgi/trace) and records the
`ip=` the endpoint saw.

The output is relay-egress context. It is NOT an attacker list: the volunteer who
hosts a probe is not the requester, residential IPs are dynamic, and the rows are
kept out of every detection output (Sigma / Logpresso / high-risk CIDRs).

Rate limits: the API deducts one point per probe. Anonymous callers get 250 per
hour; set GLOBALPING_TOKEN for an account limit plus credits. The script stops
when the limit is reached and keeps everything collected so far; rerun later to
continue (already-observed groups are skipped with --resume).
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from data_model import ROOT

API = "https://api.globalping.io/v1"
OUT_FILE = ROOT / "data" / "relay" / "globalping-egress.csv"
TRACE_TARGET = "1.1.1.1"
TRACE_PATH = "/cdn-cgi/trace"
SOURCE = "globalping http measurement -> https://1.1.1.1/cdn-cgi/trace"
USER_AGENT = "anonymous-vps-intel/1.0 (+https://github.com/windshock/anonymous-vps)"
MAX_PROBES_PER_MEASUREMENT = 50  # anonymous cap; also fine for authenticated callers
POLL_INTERVAL = 2.0
POLL_TIMEOUT = 60.0

FIELDNAMES = [
    "ip", "asn", "network", "country", "city", "network_type",
    "adopted_by", "observed_at", "measurement_id", "source",
]


class RateLimited(Exception):
    pass


def _request(method: str, url: str, token: str | None, body: dict | None = None) -> dict:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise RateLimited(exc.read().decode(errors="replace")) from exc
        raise SystemExit(f"❌ {method} {url}: HTTP {exc.code} {exc.read().decode(errors='replace')}") from exc


def network_type(tags: list[str]) -> str:
    if "eyeball-network" in tags:
        return "eyeball"
    if "datacenter-network" in tags:
        return "datacenter"
    return "unknown"


def adopted_by(tags: list[str]) -> str:
    """GitHub users who adopted the probe (`u-<user>` tags, sub-tags dropped)."""
    users = sorted({t[2:] for t in tags if t.startswith("u-") and ":" not in t})
    return ";".join(users)


def group_key(location: dict) -> tuple[str, str, int]:
    return (location["country"], location["city"], int(location["asn"]))


def plan_groups(probes: list[dict], countries: set[str] | None, eyeball_only: bool) -> Counter:
    """(country, city, asn) -> probe count. A probe belongs to exactly one group."""
    groups: Counter = Counter()
    for probe in probes:
        loc = probe["location"]
        if countries and loc["country"] not in countries:
            continue
        if eyeball_only and network_type(probe.get("tags", [])) != "eyeball":
            continue
        groups[group_key(loc)] += 1
    return groups


def batch_locations(groups: Counter, cap: int = MAX_PROBES_PER_MEASUREMENT) -> list[list[dict]]:
    """Pack group filters into measurements whose limits sum to at most `cap`."""
    batches: list[list[dict]] = []
    current: list[dict] = []
    used = 0
    for (country, city, asn), count in sorted(groups.items()):
        remaining = count
        while remaining > 0:
            take = min(remaining, cap)
            if used + take > cap:
                batches.append(current)
                current, used = [], 0
            current.append({"country": country, "city": city, "asn": asn, "limit": take})
            used += take
            remaining -= take
    if current:
        batches.append(current)
    return batches


def parse_trace_ip(body: str | None) -> str | None:
    for line in (body or "").splitlines():
        if line.startswith("ip="):
            return line[3:].strip() or None
    return None


def rows_from_measurement(measurement: dict, observed_at: str) -> list[dict[str, str]]:
    rows = []
    for result in measurement.get("results", []):
        probe, res = result["probe"], result["result"]
        ip = parse_trace_ip(res.get("rawBody"))
        if not ip:
            continue
        tags = probe.get("tags", [])
        rows.append(
            {
                "ip": ip,
                "asn": f"AS{probe['asn']}",
                "network": probe.get("network", ""),
                "country": probe.get("country", ""),
                "city": probe.get("city", ""),
                "network_type": network_type(tags),
                "adopted_by": adopted_by(tags),
                "observed_at": observed_at,
                "measurement_id": measurement["id"],
                "source": SOURCE,
            }
        )
    return rows


def run_measurement(locations: list[dict], token: str | None) -> dict:
    body = {
        "type": "http",
        "target": TRACE_TARGET,
        "locations": locations,
        "measurementOptions": {
            "protocol": "HTTPS",
            "request": {"method": "GET", "path": TRACE_PATH},
        },
    }
    created = _request("POST", f"{API}/measurements", token, body)
    deadline = time.monotonic() + POLL_TIMEOUT
    while True:
        time.sleep(POLL_INTERVAL)
        measurement = _request("GET", f"{API}/measurements/{created['id']}", None)
        if measurement.get("status") != "in-progress" or time.monotonic() > deadline:
            return measurement


def load_existing(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def merge_rows(existing: list[dict], fresh: list[dict], replaced_countries: set[str] | None) -> list[dict]:
    """Fresh observations replace stale rows for the collected countries (or all)."""
    if replaced_countries is None:
        kept = []
    else:
        kept = [r for r in existing if r["country"] not in replaced_countries]
    by_ip = {r["ip"]: r for r in kept}
    for row in fresh:
        by_ip[row["ip"]] = row
    return sorted(by_ip.values(), key=lambda r: (r["country"], r["city"], r["asn"], r["ip"]))


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Observe Globalping probe egress IPs (relay-egress context)")
    parser.add_argument("--country", action="append", metavar="CC",
                        help="Only probes in this ISO country (repeatable). Default: all countries")
    parser.add_argument("--eyeball-only", action="store_true", help="Only residential (eyeball-network) probes")
    parser.add_argument("--resume", action="store_true",
                        help="Skip groups whose probe count is already covered by existing rows")
    parser.add_argument("--dry-run", action="store_true", help="Print the measurement plan without running it")
    args = parser.parse_args()

    token = os.environ.get("GLOBALPING_TOKEN") or None
    countries = {c.upper() for c in args.country} if args.country else None

    probes = _request("GET", f"{API}/probes", None)
    groups = plan_groups(probes, countries, args.eyeball_only)
    existing = load_existing(OUT_FILE)
    if args.resume:
        seen = Counter((r["country"], r["city"], int(r["asn"].lstrip("AS"))) for r in existing)
        groups = Counter({k: v for k, v in groups.items() if seen[k] < v})
    batches = batch_locations(groups)
    total = sum(groups.values())
    print(f"🛰  {len(probes)} probes online; {total} selected in {len(groups)} groups -> {len(batches)} measurements"
          f" ({'token' if token else 'anonymous'})", flush=True)
    if args.dry_run:
        for batch in batches:
            print(json.dumps(batch, ensure_ascii=False))
        return

    observed_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    fresh: list[dict] = []
    stopped = False
    for i, batch in enumerate(batches, 1):
        try:
            measurement = run_measurement(batch, token)
        except RateLimited as exc:
            print(f"⏸  Rate limit reached after {i - 1}/{len(batches)} measurements: {exc}", flush=True)
            stopped = True
            break
        rows = rows_from_measurement(measurement, observed_at)
        fresh.extend(rows)
        print(f"   [{i}/{len(batches)}] {measurement['id']}: {len(rows)} egress IPs", flush=True)

    # A partial run must not drop rows it did not get to re-observe.
    replaced = set() if (args.resume or stopped) else countries
    rows = merge_rows(existing, fresh, replaced)
    write_rows(OUT_FILE, rows)
    print(f"✅ {len(fresh)} observed this run; {len(rows)} rows -> {OUT_FILE}", flush=True)
    if stopped:
        sys.exit(2)


if __name__ == "__main__":
    main()
