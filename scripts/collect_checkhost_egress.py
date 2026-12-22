#!/usr/bin/env python3
"""
collect_checkhost_egress.py — Record the public egress IPs of Check-Host nodes.

Check-Host (https://check-host.net) is a public measurement network: anyone can
ask its volunteer/operator-hosted nodes to fetch an arbitrary URL, ping, or do a
TCP/DNS check, so a requester can borrow a node's IP as HTTP egress. Unlike
Globalping, Check-Host publishes each node's IP directly, so no measurement is
needed — this script just reads the node directory and records it.

The output is relay-egress context, the same category as globalping-egress.csv:
the node operator is not the requester, so these IPs are NOT an attacker list and
stay out of every detection output (Sigma / Logpresso / high-risk CIDRs). A match
on this set means "a public relay/measurement egress", never a verdict on the IP.

Each run is a full snapshot of the node directory. Rows are merged by IP:
unchanged nodes keep their original observed_at (so the file only changes when the
node set changes), new or changed nodes get a fresh observed_at, and nodes not seen
for --prune-after days are dropped.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from data_model import ROOT

NODES_URL = "https://check-host.net/nodes/hosts"
OUT_FILE = ROOT / "data" / "relay" / "checkhost-egress.csv"
SOURCE = "checkhost nodes api -> https://check-host.net/nodes/hosts"
USER_AGENT = "anonymous-vps-intel/1.0 (+https://github.com/windshock/anonymous-vps)"

# Same schema as data/relay/globalping-egress.csv so consumers parse both identically.
FIELDNAMES = [
    "ip", "asn", "network", "country", "city", "network_type",
    "adopted_by", "observed_at", "measurement_id", "source",
]

# Fields that identify a node's observation; a change in any of these re-stamps observed_at.
IDENTITY = ("asn", "network", "country", "city", "network_type")


def _utc(delta_days: float = 0) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=delta_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch_nodes(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"❌ GET {url}: HTTP {exc.code} {exc.read().decode(errors='replace')}") from exc
    # The directory is either {hostname: {...}} or {"nodes": {hostname: {...}}}.
    nodes = data.get("nodes", data) if isinstance(data, dict) else {}
    if not isinstance(nodes, dict) or not nodes:
        raise SystemExit(f"❌ GET {url}: unexpected node directory shape")
    return nodes


def rows_from_nodes(nodes: dict, observed_at: str) -> list[dict]:
    rows: list[dict] = []
    for hostname, info in nodes.items():
        if not isinstance(info, dict):
            continue
        ip = (info.get("ip") or "").strip()
        if not ip:
            continue
        loc = info.get("location") or []
        country = (loc[0].upper() if len(loc) > 0 and loc[0] else "")
        city = (loc[2] if len(loc) > 2 and loc[2] else "")
        asn = (info.get("asn") or "").strip()
        rows.append({
            "ip": ip,
            "asn": asn,
            "network": "",            # not exposed by the node directory
            "country": country,
            "city": city,
            "network_type": "datacenter",  # Check-Host nodes are server-hosted
            "adopted_by": hostname,   # the node's own hostname (e.g. at1.node.check-host.net)
            "observed_at": observed_at,
            "measurement_id": "",
            "source": SOURCE,
        })
    return rows


def load_existing(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def merge_rows(existing: list[dict], fresh: list[dict], prune_before: str) -> list[dict]:
    """Preserve observed_at for unchanged nodes; re-stamp new/changed; drop stale absent nodes."""
    old_by_ip = {r["ip"]: r for r in existing}
    fresh_ips = {r["ip"] for r in fresh}
    merged: dict[str, dict] = {}
    for row in fresh:
        prev = old_by_ip.get(row["ip"])
        if prev and all(prev.get(k, "") == row[k] for k in IDENTITY):
            merged[row["ip"]] = prev  # unchanged — keep original observed_at
        else:
            merged[row["ip"]] = row    # new or changed — fresh observed_at
    # Keep recently-seen nodes that are absent from this snapshot (tolerate transient gaps).
    for row in existing:
        if row["ip"] not in fresh_ips and row.get("observed_at", "") >= prune_before:
            merged.setdefault(row["ip"], row)
    return sorted(merged.values(), key=lambda r: (r["country"], r["city"], r["asn"], r["ip"]))


def write_rows(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Record Check-Host node egress IPs (relay-egress context)")
    parser.add_argument("--prune-after", type=float, default=30, metavar="DAYS",
                        help="Drop nodes not seen in the directory for this long (default: 30)")
    parser.add_argument("--dry-run", action="store_true", help="Print the snapshot without writing")
    args = parser.parse_args()

    nodes = fetch_nodes(NODES_URL)
    fresh = rows_from_nodes(nodes, _utc(0))
    print(f"🛰  {len(nodes)} nodes listed; {len(fresh)} with egress IPs", flush=True)
    if args.dry_run:
        for row in sorted(fresh, key=lambda r: (r["country"], r["city"], r["ip"])):
            print(f"   {row['ip']:<16} {row['asn']:<10} {row['country']:<3} {row['city']} ({row['adopted_by']})")
        return

    rows = merge_rows(load_existing(OUT_FILE), fresh, _utc(args.prune_after))
    write_rows(OUT_FILE, rows)
    print(f"✅ {len(fresh)} nodes observed; {len(rows)} rows -> {OUT_FILE}", flush=True)


if __name__ == "__main__":
    main()
