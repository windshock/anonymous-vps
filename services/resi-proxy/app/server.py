#!/usr/bin/env python3
"""In-memory residential-proxy lookup server.

Loads the retained Layer3 feed (residential_proxies.csv.gz) into compact sorted
arrays and answers HTTP /lookup for investigation / detection-card enrichment.
This is the low-QPS path; the hot path (ML-X's 2-min bloom mmap) is a file, not
this server, so an outage here never blocks ML-X.

Context only. A hit means "seen as a residential-proxy exit in the last 30 days",
never an automated-block verdict — these are mostly real home lines with proxyware.

Memory: parsed into `array` (compact, no per-row Python objects) then numpy views;
~tens of millions of IPv4 ≈ a few hundred MB. Reloads when the feed mtime changes.

Env: FEED_PATH, PROVIDER_MAP_PATH, PORT(=8080), RELOAD_POLL_SEC(=300).
Endpoints: GET /lookup?ip=A.B.C.D , GET /healthz , GET /stats
"""
from __future__ import annotations

import csv
import gzip
import json
import os
import socket
import struct
import threading
import time
from array import array
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import numpy as np

FEED_PATH = Path(os.environ.get("FEED_PATH", "/data/feed/residential_proxies.csv.gz"))
PROVIDER_MAP_PATH = Path(os.environ.get("PROVIDER_MAP_PATH", "/data/feed/provider_map.csv"))
PORT = int(os.environ.get("PORT", "8080"))
RELOAD_POLL_SEC = int(os.environ.get("RELOAD_POLL_SEC", "300"))


def _ip_to_int(ip: str) -> int | None:
    try:
        return struct.unpack("!I", socket.inet_aton(ip))[0]
    except OSError:
        return None


class Dataset:
    """Immutable snapshot of one feed load; swapped in atomically on reload."""

    def __init__(self) -> None:
        self.ips = np.empty(0, dtype=np.uint32)        # sorted
        self.last_seen = np.empty(0, dtype=np.uint32)
        self.percent = np.empty(0, dtype=np.uint8)
        self.ds_code = np.empty(0, dtype=np.uint16)
        self.ds_strings: list[str] = []                # code -> ";"-separated provider numbers
        self.provider_map: dict[str, str] = {}         # provider number -> name
        self.count = 0
        self.as_of = 0.0

    def providers(self, code: int) -> list[str]:
        raw = self.ds_strings[code] if 0 <= code < len(self.ds_strings) else ""
        out = []
        for num in raw.split(";"):
            num = num.strip()
            if num:
                out.append(self.provider_map.get(num, num))
        return out

    def lookup(self, ip: str) -> dict:
        v = _ip_to_int(ip)
        if v is None:
            return {"ip": ip, "error": "invalid_ip"}
        i = int(np.searchsorted(self.ips, np.uint32(v)))
        if i < self.count and int(self.ips[i]) == v:
            return {
                "ip": ip,
                "is_residential_proxy": True,
                "last_seen": int(self.last_seen[i]),
                "percent_days_seen": int(self.percent[i]),
                "providers": self.providers(int(self.ds_code[i])),
                "as_of": int(self.as_of),
            }
        return {"ip": ip, "is_residential_proxy": False, "as_of": int(self.as_of)}


def _load_provider_map(path: Path) -> dict[str, str]:
    m: dict[str, str] = {}
    if not path.exists():
        return m
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            num = (row.get("provider_number") or "").strip()
            name = (row.get("provider_name") or "").strip()
            if num:
                m[num] = name
    return m


def load_dataset(feed: Path, pmap: Path) -> Dataset:
    ips = array("I")
    last_seen = array("I")
    percent = array("B")
    ds_code = array("H")
    ds_index: dict[str, int] = {}
    ds_strings: list[str] = []

    opener = gzip.open if feed.suffix == ".gz" else open
    with opener(feed, "rt", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            v = _ip_to_int((row.get("ip") or "").strip())
            if v is None:
                continue
            ips.append(v)
            try:
                last_seen.append(int(float(row.get("last_seen") or 0)) & 0xFFFFFFFF)
            except ValueError:
                last_seen.append(0)
            try:
                pct = int(float(row.get("percent_days_seen") or 0))
            except ValueError:
                pct = 0
            percent.append(max(0, min(255, pct)))
            ds = (row.get("data_sources") or "").strip()
            code = ds_index.get(ds)
            if code is None:
                code = len(ds_strings)
                ds_index[ds] = code
                ds_strings.append(ds)
            ds_code.append(code & 0xFFFF)

    ds = Dataset()
    ds.provider_map = _load_provider_map(pmap)
    ds.ds_strings = ds_strings
    ds.count = len(ips)
    if ds.count:
        ip_arr = np.frombuffer(bytes(ips), dtype=np.uint32)
        order = np.argsort(ip_arr, kind="stable")
        ds.ips = ip_arr[order].copy()
        ds.last_seen = np.frombuffer(bytes(last_seen), dtype=np.uint32)[order].copy()
        ds.percent = np.frombuffer(bytes(percent), dtype=np.uint8)[order].copy()
        ds.ds_code = np.frombuffer(bytes(ds_code), dtype=np.uint16)[order].copy()
    ds.as_of = feed.stat().st_mtime if feed.exists() else time.time()
    return ds


class State:
    def __init__(self) -> None:
        self.ds = Dataset()
        self.ready = False
        self.loaded_mtime = 0.0
        self.lock = threading.Lock()

    def maybe_reload(self) -> None:
        try:
            mtime = FEED_PATH.stat().st_mtime
        except OSError:
            return
        if mtime == self.loaded_mtime and self.ready:
            return
        new = load_dataset(FEED_PATH, PROVIDER_MAP_PATH)
        with self.lock:
            self.ds = new
            self.ready = True
            self.loaded_mtime = mtime
        print(f"loaded {new.count:,} IPs (as_of {int(new.as_of)})", flush=True)


STATE = State()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, obj: dict) -> None:
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        if u.path == "/healthz":
            self._send(200 if STATE.ready else 503, {"ready": STATE.ready, "count": STATE.ds.count})
            return
        if u.path == "/stats":
            self._send(200, {"count": STATE.ds.count, "as_of": int(STATE.ds.as_of),
                             "providers": len(STATE.ds.provider_map), "ready": STATE.ready})
            return
        if u.path == "/lookup":
            if not STATE.ready:
                self._send(503, {"error": "not_ready"})
                return
            ip = (parse_qs(u.query).get("ip") or [""])[0].strip()
            if not ip:
                self._send(400, {"error": "missing_ip"})
                return
            self._send(200, STATE.ds.lookup(ip))
            return
        self._send(404, {"error": "not_found"})

    def log_message(self, *_a) -> None:  # quiet access log
        pass


def _reloader() -> None:
    while True:
        try:
            STATE.maybe_reload()
        except Exception as e:  # noqa: BLE001 — keep serving the last good dataset
            print(f"reload 실패: {type(e).__name__}: {e}", flush=True)
        time.sleep(RELOAD_POLL_SEC)


def main() -> None:
    threading.Thread(target=_reloader, daemon=True).start()
    httpd = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"resi-proxy-lookup listening on :{PORT} (feed {FEED_PATH})", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
