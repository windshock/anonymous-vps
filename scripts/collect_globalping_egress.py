#!/usr/bin/env python3
"""
collect_globalping_egress.py — Observe the public egress IPs of Globalping probes.

Globalping (https://globalping.io, run by jsDelivr) lets anyone send GET / HEAD /
OPTIONS HTTP requests from thousands of volunteer-hosted probes, many of them on
residential (eyeball) lines. Traffic leaves from the probe host's own public IP,
so a requester can borrow those IPs as egress. The probe list API does not expose
IPs, so this script observes them: it runs an HTTP measurement from every probe
to an IP-echo endpoint and records the egress IP the endpoint reported. It tries
a short list of endpoints in order and falls through to the next if Globalping
refuses to measure one (e.g. HTTP 400 "blacklisted address or domain").

The output is relay-egress context. It is NOT an attacker list: the volunteer who
hosts a probe is not the requester, residential IPs are dynamic, and the rows are
kept out of every detection output (Sigma / Logpresso / high-risk CIDRs).

Rate limits: the API deducts one point per probe. Anonymous callers get 250 per
hour; set GLOBALPING_TOKEN for an account limit plus credits. The script stops
when the limit is reached and keeps everything collected so far.

Each run is a rolling refresh, so it can run on a schedule: it measures probe
groups that have no rows yet or whose rows are older than --stale-after days,
residential groups and never-seen groups first. Fresh results replace the
previous rows of their group (dynamic IPs do not pile up), and rows older than
--prune-after days (probes that went away) are dropped.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from data_model import ROOT

API = "https://api.globalping.io/v1"
OUT_FILE = ROOT / "data" / "relay" / "globalping-egress.csv"
# Ordered IP-echo fallback. Each run uses the first target Globalping agrees to
# measure, then sticks with it for the whole run. Targets 1-2 are path-less, so
# they stay unaffected by Globalping #957 (which will require auth for HTTP
# measurements that carry a path/query/headers); 3-4 use Cloudflare's trace path.
TARGETS = [
    {"target": "checkip.amazonaws.com", "path": "/",              "url": "https://checkip.amazonaws.com/"},
    {"target": "api.ipify.org",         "path": "/",              "url": "https://api.ipify.org/"},
    {"target": "1.1.1.1",               "path": "/cdn-cgi/trace", "url": "https://1.1.1.1/cdn-cgi/trace"},
    {"target": "www.cloudflare.com",    "path": "/cdn-cgi/trace", "url": "https://www.cloudflare.com/cdn-cgi/trace"},
]


def source_label(url: str) -> str:
    return f"globalping http measurement -> {url}"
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


class Forbidden(Exception):
    """API refused this IP (HTTP 403 access_forbidden). On shared CI runners the
    egress IP is sometimes on Globalping's block list; this is transient and the
    next run usually lands on a clean IP."""


class TargetRejected(Exception):
    """API refused to create a measurement for this target (HTTP 400, e.g.
    '"target" is a blacklisted address or domain'). Fall through to the next
    target in TARGETS."""


def _brief(exc: Exception) -> str:
    return " ".join(str(exc).split())[:200]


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
        if exc.code == 403:
            raise Forbidden(exc.read().decode(errors="replace")) from exc
        if exc.code == 400:
            raise TargetRejected(exc.read().decode(errors="replace")) from exc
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


def eyeball_groups(probes: list[dict]) -> set[tuple[str, str, int]]:
    return {group_key(p["location"]) for p in probes if network_type(p.get("tags", [])) == "eyeball"}


def row_group(row: dict) -> tuple[str, str, int]:
    return (row["country"], row["city"], int(row["asn"].lstrip("AS")))


def due_groups(groups: Counter, existing: list[dict], stale_before: str,
               eyeball: set[tuple[str, str, int]]) -> list[tuple[tuple[str, str, int], int]]:
    """Groups that need measuring, in priority order.

    A group is due when it has fewer fresh rows than online probes. Residential
    groups come first, then never-seen groups, then the oldest observations.
    """
    fresh: Counter = Counter()
    newest: dict[tuple[str, str, int], str] = {}
    for row in existing:
        key = row_group(row)
        if row["observed_at"] >= stale_before:
            fresh[key] += 1
        newest[key] = max(newest.get(key, ""), row["observed_at"])
    due = [(key, count) for key, count in groups.items() if fresh[key] < count]
    return sorted(due, key=lambda item: (item[0] not in eyeball, newest.get(item[0], ""), item[0]))


def batch_locations(groups, cap: int = MAX_PROBES_PER_MEASUREMENT) -> list[list[dict]]:
    """Pack group filters, in the given order, into measurements whose limits sum to at most `cap`."""
    items = sorted(groups.items()) if isinstance(groups, Counter) else list(groups)
    batches: list[list[dict]] = []
    current: list[dict] = []
    used = 0
    for (country, city, asn), count in items:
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


def parse_ip(body: str | None) -> str | None:
    """Egress IP from a measurement body — a Cloudflare trace `ip=<addr>` line or
    a plain IP-echo body (checkip/ipify return just the address). Validated with
    `ipaddress`, so non-IP lines (HTML or error pages) are ignored."""
    for raw in (body or "").splitlines():
        line = raw.strip()
        cand = line[3:].strip() if line.startswith("ip=") else line
        if not cand:
            continue
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return None


def rows_from_measurement(measurement: dict, observed_at: str, source: str) -> list[dict[str, str]]:
    rows = []
    for result in measurement.get("results", []):
        probe, res = result["probe"], result["result"]
        ip = parse_ip(res.get("rawBody"))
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
                "source": source,
            }
        )
    return rows


def run_measurement(locations: list[dict], token: str | None, tgt: dict) -> dict:
    request = {"method": "GET"}
    if tgt["path"] and tgt["path"] != "/":
        request["path"] = tgt["path"]          # 1-2 stay path-less (Globalping #957-safe)
    body = {
        "type": "http",
        "target": tgt["target"],
        "locations": locations,
        "measurementOptions": {"protocol": "HTTPS", "request": request},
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


def merge_rows(existing: list[dict], fresh: list[dict], prune_before: str = "") -> list[dict]:
    """Fresh rows replace their group's previous rows; rows older than prune_before are dropped."""
    refreshed = {row_group(r) for r in fresh}
    kept = [r for r in existing if row_group(r) not in refreshed and r["observed_at"] >= prune_before]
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


def _utc(delta_days: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=delta_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def main() -> None:
    parser = argparse.ArgumentParser(description="Observe Globalping probe egress IPs (relay-egress context)")
    parser.add_argument("--country", action="append", metavar="CC",
                        help="Only probes in this ISO country (repeatable). Default: all countries")
    parser.add_argument("--eyeball-only", action="store_true", help="Only residential (eyeball-network) probes")
    parser.add_argument("--stale-after", type=float, default=7, metavar="DAYS",
                        help="Re-measure groups whose rows are older than this (default: 7)")
    parser.add_argument("--prune-after", type=float, default=30, metavar="DAYS",
                        help="Drop rows not re-observed for this long (default: 30)")
    parser.add_argument("--dry-run", action="store_true", help="Print the measurement plan without running it")
    args = parser.parse_args()

    token = os.environ.get("GLOBALPING_TOKEN") or None
    countries = {c.upper() for c in args.country} if args.country else None

    try:
        probes = _request("GET", f"{API}/probes", None)
    except Forbidden as exc:
        print(f"⚠  API forbade this egress IP, nothing collected (transient on shared "
              f"runners; retry gets a different IP): {exc}", flush=True)
        sys.exit(3)
    existing = load_existing(OUT_FILE)
    due = due_groups(plan_groups(probes, countries, args.eyeball_only), existing,
                     _utc(args.stale_after), eyeball_groups(probes))
    batches = batch_locations(due)
    print(f"🛰  {len(probes)} probes online; {sum(c for _, c in due)} due in {len(due)} groups"
          f" -> {len(batches)} measurements ({'token' if token else 'anonymous'})", flush=True)
    if args.dry_run:
        for batch in batches:
            print(json.dumps(batch, ensure_ascii=False))
        return

    observed_at = _utc(0)
    fresh: list[dict] = []
    stop_code = 0
    used: dict | None = None          # target chosen on the first accepted measurement
    for i, batch in enumerate(batches, 1):
        try:
            if used is None:
                for tgt in TARGETS:   # first batch: take the first target the API accepts
                    try:
                        measurement = run_measurement(batch, token, tgt)
                    except TargetRejected as exc:
                        print(f"↪  {tgt['url']} refused, trying next: {_brief(exc)}", flush=True)
                        continue
                    used = tgt
                    break
                if used is None:      # every fallback target refused measurement creation
                    print("⚠  Globalping refused every fallback target "
                          f"({', '.join(t['url'] for t in TARGETS)}); kept previous data.", flush=True)
                    stop_code = 4
                    break
            else:
                measurement = run_measurement(batch, token, used)
        except RateLimited as exc:
            print(f"⏸  Rate limit reached after {i - 1}/{len(batches)} measurements: {exc}", flush=True)
            stop_code = 2
            break
        except Forbidden as exc:
            print(f"⚠  API forbade this egress IP after {i - 1}/{len(batches)} measurements "
                  f"(transient on shared runners): {exc}", flush=True)
            stop_code = 3
            break
        except TargetRejected as exc:
            # The chosen target was accepted earlier, so a later refusal is unexpected: stop, keep data.
            print(f"⚠  {used['url']} refused mid-run; kept previous data: {_brief(exc)}", flush=True)
            stop_code = 4
            break
        rows = rows_from_measurement(measurement, observed_at, source_label(used["url"]))
        fresh.extend(rows)
        print(f"   [{i}/{len(batches)}] {measurement['id']}: {len(rows)} egress IPs via {used['url']}", flush=True)

    rows = merge_rows(existing, fresh, _utc(args.prune_after))
    write_rows(OUT_FILE, rows)
    print(f"✅ {len(fresh)} observed this run via {used['url'] if used else 'none'}; "
          f"{len(rows)} rows -> {OUT_FILE}", flush=True)
    if stop_code:
        sys.exit(stop_code)


if __name__ == "__main__":
    main()
