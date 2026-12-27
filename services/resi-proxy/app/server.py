#!/usr/bin/env python3
"""In-memory residential-proxy lookup server.

Loads the retained Layer3 feed (residential_proxies.csv.gz) into compact sorted
arrays and answers HTTP /lookup for investigation / detection-card enrichment.
This is the low-QPS path; the hot path (ML-X's bloom mmap) is a file, not this
server, so an outage here never blocks ML-X.

Context only. A hit means "seen as a residential-proxy exit in the last 30 days",
never an automated-block verdict — these are mostly real home lines with proxyware.

Memory: the feed is ~80M rows, each with ~11 provider numbers drawn from a few
hundred distinct values but with millions of distinct *combinations*. It is parsed
by streaming straight into compact `array` buffers (no per-row Python objects, no
giant intermediate list) and kept lossless:
  ip                uint32, sorted (binary-search key)
  order             uint32, sorted position -> original row index
  last_seen         stored as (value - base); uint16 if the range fits, else uint32
  percent_days_seen uint8
  data_sources      each provider number coded individually (CSR: a flat uint16
                    code array + per-row offsets) with a small code->number table;
                    coding the whole ";"-joined string would need millions of table
                    entries, so we code the numbers, not the combination.
Reload releases the previous dataset before building the new one (the node is
memory-tight, so holding old+new at once is avoided); this opens a brief not-ready
window during the daily reload, acceptable for this low-QPS, no-hot-consumer path.

Env: FEED_PATH, PROVIDER_MAP_PATH, PORT(=8080), RELOAD_POLL_SEC(=300).
Endpoints: GET /lookup?ip=A.B.C.D , GET /healthz , GET /stats
"""
from __future__ import annotations

import csv
import gc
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
    """Immutable snapshot of one feed load; swapped in atomically on reload.

    Lookup: binary-search `ips` for the address, map the sorted position back to
    the original row via `order`, then read the per-row columns (which stay in
    original row order). `data_sources` is reconstructed from the CSR code arrays.
    """

    def __init__(self) -> None:
        self.ips = np.empty(0, dtype=np.uint32)        # sorted ascending
        self.order = np.empty(0, dtype=np.uint32)      # sorted pos -> original row
        self.last_seen = np.empty(0, dtype=np.uint16)  # value - last_seen_base
        self.last_seen_base = 0
        self.percent = np.empty(0, dtype=np.uint8)
        self.ds_ids = np.empty(0, dtype=np.uint16)     # flattened provider-number codes
        self.ds_off = np.empty(0, dtype=np.uint32)     # row r -> codes [ds_off[r]:ds_off[r+1]]
        self.ds_tokens: list[str] = []                 # code -> provider-number string
        self._bufs: tuple = ()                         # backing array() objects (keep views alive)
        self.provider_map: dict[str, str] = {}         # provider number -> name
        self.count = 0
        self.as_of = 0.0

    def numbers(self, orig: int) -> list[str]:
        """Provider numbers for an original row index (verbatim, order preserved)."""
        s = int(self.ds_off[orig])
        e = int(self.ds_off[orig + 1])
        toks = self.ds_tokens
        return [toks[c] for c in self.ds_ids[s:e].tolist()]

    def providers(self, orig: int) -> list[str]:
        pm = self.provider_map
        return [pm.get(n, n) for n in self.numbers(orig)]

    def lookup(self, ip: str) -> dict:
        v = _ip_to_int(ip)
        if v is None:
            return {"ip": ip, "error": "invalid_ip"}
        i = int(np.searchsorted(self.ips, np.uint32(v)))
        if i < self.count and int(self.ips[i]) == v:
            orig = int(self.order[i])
            return {
                "ip": ip,
                "is_residential_proxy": True,
                "last_seen": self.last_seen_base + int(self.last_seen[orig]),
                "percent_days_seen": int(self.percent[orig]),
                "providers": self.providers(orig),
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
    ips = array("I")          # uint32 ip, original row order
    last_seen = array("I")    # uint32 epoch seconds
    percent = array("B")      # uint8
    ds_ids = array("H")       # uint16 provider-number codes, flattened (CSR)
    ds_off = array("I")       # uint32 offsets, len == rows + 1
    tok_index: dict[str, int] = {}
    tokens: list[str] = []

    opener = gzip.open if feed.suffix == ".gz" else open
    with opener(feed, "rt", errors="replace", newline="") as f:
        f.readline()                                   # header: ip,last_seen,percent_days_seen,data_sources
        for line in f:
            parts = line.rstrip("\n").split(",", 3)
            if len(parts) < 4:
                continue
            v = _ip_to_int(parts[0])
            if v is None:
                continue
            ips.append(v)
            try:
                last_seen.append(int(float(parts[1])) & 0xFFFFFFFF)
            except ValueError:
                last_seen.append(0)
            try:
                p = int(float(parts[2]))
            except ValueError:
                p = 0
            percent.append(0 if p < 0 else 255 if p > 255 else p)
            ds_off.append(len(ds_ids))
            dsf = parts[3]
            if dsf:
                for num in dsf.split(";"):
                    if not num:
                        continue
                    c = tok_index.get(num)
                    if c is None:
                        c = len(tokens)
                        if c > 0xFFFF:                 # ~hundreds expected; guard the uint16 code
                            raise RuntimeError("too many distinct provider numbers for uint16 codes")
                        tok_index[num] = c
                        tokens.append(num)
                    ds_ids.append(c)
        ds_off.append(len(ds_ids))                     # final sentinel

    out = Dataset()
    out.provider_map = _load_provider_map(pmap)
    out.ds_tokens = tokens
    out.count = len(ips)
    out.as_of = feed.stat().st_mtime if feed.exists() else time.time()
    if out.count:
        # Sort by ip via an index permutation; big columns stay in original order
        # and are read through `order`, so only `ips` is reordered into a copy.
        ip_view = np.frombuffer(ips, dtype=np.uint32)          # view over array buffer
        order = np.argsort(ip_view)                            # int64 (transient)
        out.order = order.astype(np.uint32)
        del order
        out.ips = ip_view[out.order].copy()                   # sorted ip, detached
        del ip_view
        ips = array("I")                                      # free the ip buffer

        ls_view = np.frombuffer(last_seen, dtype=np.uint32)
        base = int(ls_view.min())
        diff = ls_view - np.uint32(base)                      # uint32 (ls_view >= base)
        if int(diff.max()) <= 0xFFFF:
            out.last_seen = diff.astype(np.uint16)            # detached copy
            del diff
        else:
            out.last_seen = diff.copy()                       # detach before freeing buffer
            del diff
        out.last_seen_base = base
        del ls_view
        last_seen = array("I")                                # free

        # percent and the CSR arrays stay as read-only views over their buffers
        out.percent = np.frombuffer(percent, dtype=np.uint8)
        out.ds_ids = np.frombuffer(ds_ids, dtype=np.uint16)
        out.ds_off = np.frombuffer(ds_off, dtype=np.uint32)
        out._bufs = (percent, ds_ids, ds_off)
    return out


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
        # Memory-tight node: drop the previous dataset before building the new one
        # so peak memory stays at ~one dataset. Brief not-ready window on reload.
        with self.lock:
            self.ds = Dataset()
            self.ready = False
        gc.collect()
        new = load_dataset(FEED_PATH, PROVIDER_MAP_PATH)
        with self.lock:
            self.ds = new
            self.ready = True
            self.loaded_mtime = mtime
        print(f"loaded {new.count:,} IPs (as_of {int(new.as_of)}, "
              f"{len(new.ds_tokens)} provider numbers)", flush=True)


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
                             "provider_numbers": len(STATE.ds.ds_tokens),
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
