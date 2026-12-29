#!/usr/bin/env python3
"""Local residential-proxy IPv4 check (anonymous-vps).

Default: an **exact** IPv4 index with observation metadata (L3EXACT1) — no false
positives, plus "observed N/30 days", "last seen N days ago", and a frequency band.
The legacy Bloom filter (L3BLOOM1) is still supported for existing users. Standard
library only, single file, Python 3.10+. Queries never touch the network; only
--update downloads.

  curl -fsSLO https://raw.githubusercontent.com/windshock/anonymous-vps/main/scripts/proxy_check.py
  python3 proxy_check.py --update              # always-on index (>=83% of days), public Google Drive
  python3 proxy_check.py --residential --update # wider index: all bands (observed >=17% of days)
  python3 proxy_check.py 192.0.2.1              # MATCH / NO + metadata + band
  python3 proxy_check.py --file ips.txt --json
  python3 proxy_check.py --bloom alwayson.bloom 192.0.2.1   # legacy Bloom (MAYBE/NO)

A MATCH means the address is in the published snapshot and reports a frequency band:
always-on (>=83% of the last 30 days), frequent (50-82%), occasional (17-49%), or rare
(<17%). It describes infrastructure, not intent — most of these are real home lines
running proxyware — so verify the observation time and request behavior before acting;
a match is never grounds for an automatic block. A NO means the address is absent from
THIS index/snapshot, which is NOT proof it is not a proxy: the default always-on index
holds only the >=83% band, so lower-band exits read NO there — use --residential (the
>=17% index) to see them.
"""
import argparse
import gzip
import hashlib
import ipaddress
import json
import os
import struct
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

# Public Google Drive download (exact index, gzip). Only --update contacts it.
EXACT_URL = "https://drive.usercontent.google.com/download?id=19Eau09h4pjmMT9q-hcYDAjYqHL5p3HHp&export=download&confirm=t"
# Wider residential index (observed >=17% of days, all bands), public Google Drive.
RESIDENTIAL_URL = "https://drive.usercontent.google.com/download?id=1lS-q1x2odgi3SrRvTY5Lskyd1YEML2aY&export=download&confirm=t"
BLOOM_URL = "https://drive.usercontent.google.com/download?id=120dUDbjjPvqZD3zRmj5F7OXmf33I6yzA&export=download&confirm=t"
DEFAULT_EXACT = Path(__file__).resolve().with_name("alwayson.exact")
DEFAULT_RESIDENTIAL = Path(__file__).resolve().with_name("residential.exact")
DOWNLOAD_LIMIT = 512 * 1024 * 1024
STALE_DAYS = 2                       # reference_at older than this -> data_status STALE


def frequency_band(pct):
    """Observation-frequency band for a percent_days_seen value. Context, not severity:
    a higher band only means the exit was seen on more days of the window."""
    if pct >= 83:
        return "always-on"
    if pct >= 50:
        return "frequent"
    if pct >= 17:
        return "occasional"
    return "rare"

EXACT_MAGIC = b"L3EXACT1"
EXACT_HEADER = struct.Struct("<8sHHQBBHQQ32s")
PREFIX_ENTRIES = 65537
SHA = 32
BLOOM_MAGIC = b"L3BLOOM1"
BLOOM_HEADER = struct.Struct("<8sQIQI")


def parse_ipv4(s):
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None, "INVALID"
    return (int(a), "OK") if a.version == 4 else (None, "UNSUPPORTED")


# ---------------- exact (L3EXACT1) ----------------
class Exact:
    def __init__(self, data):
        if len(data) < EXACT_HEADER.size + PREFIX_ENTRIES * 4 + SHA:
            raise ValueError("file too small for L3EXACT1")
        (magic, ver, flags, n, min_days, window, res,
         gen, ref, src) = EXACT_HEADER.unpack(data[:EXACT_HEADER.size])
        if magic != EXACT_MAGIC:
            raise ValueError("not L3EXACT1")
        if ver != 1 or flags & ~1 or res != 0:
            raise ValueError("unsupported L3EXACT1 header")
        self.has_meta = bool(flags & 1)
        self.count, self.window, self.reference_at, self.generated_at = n, window or 30, ref, gen
        self.min_days = min_days
        self._off0 = EXACT_HEADER.size
        self._suf0 = self._off0 + PREFIX_ENTRIES * 4
        self._pct0 = self._suf0 + n * 2
        self._dga0 = self._pct0 + n
        end = (self._dga0 + n) if self.has_meta else self._pct0
        if len(data) != end + SHA:
            raise ValueError("L3EXACT1 length mismatch")
        if hashlib.sha256(data[:-SHA]).digest() != data[-SHA:]:
            raise ValueError("L3EXACT1 integrity check failed")
        offs = struct.unpack_from("<%dI" % PREFIX_ENTRIES, data, self._off0)
        if offs[0] != 0 or offs[-1] != n:
            raise ValueError("L3EXACT1 offset table invalid")
        self.data = data

    def _row(self, v):
        d, p = self.data, v >> 16
        lo = struct.unpack_from("<I", d, self._off0 + p * 4)[0]
        hi = struct.unpack_from("<I", d, self._off0 + (p + 1) * 4)[0]
        end, tgt = hi, v & 0xFFFF
        while lo < hi:
            mid = (lo + hi) >> 1
            if struct.unpack_from("<H", d, self._suf0 + mid * 2)[0] < tgt:
                lo = mid + 1
            else:
                hi = mid
        return lo if (lo < end and struct.unpack_from("<H", d, self._suf0 + lo * 2)[0] == tgt) else -1

    def data_status(self, now):
        age = now - self.reference_at
        return "STALE" if age > STALE_DAYS * 86400 else "FRESH"

    def lookup(self, v, now):
        i = self._row(v)
        if i < 0:
            return {"membership": "NO", "data_status": self.data_status(now)}
        out = {"membership": "MATCH", "match_type": "exact", "data_status": self.data_status(now)}
        if self.has_meta:
            pct = self.data[self._pct0 + i]
            stored = self.data[self._dga0 + i]
            out["percent_days_seen"] = pct
            out["frequency_band"] = frequency_band(pct)
            out["observed_days"] = round(pct * self.window / 100)
            out["observation_window_days"] = self.window
            out["last_seen_days_ago"] = stored + max(0, int((now - self.reference_at) // 86400))
            out["snapshot_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.generated_at))
        return out

    def info(self):
        return {"format": "L3EXACT1", "has_metadata": self.has_meta, "entries": self.count,
                "observation_window_days": self.window, "min_observed_days": self.min_days,
                "reference_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.reference_at)),
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.generated_at)),
                "bands": "always-on >=83%, frequent 50-82%, occasional 17-49%, rare <17% of days",
                "no_means": "absent from THIS index/snapshot — not proof the IP is not a proxy"}


# ---------------- legacy bloom (L3BLOOM1) ----------------
class Bloom:
    def __init__(self, data):
        magic, m, k, n, md = BLOOM_HEADER.unpack(data[:BLOOM_HEADER.size])
        if magic != BLOOM_MAGIC or m != (len(data) - BLOOM_HEADER.size) * 8:
            raise ValueError("not a valid L3BLOOM1 file")
        self.m, self.k, self.count, self.bits = m, k, n, data[BLOOM_HEADER.size:]

    def lookup(self, v, now):
        ip = str(ipaddress.IPv4Address(v))
        d = hashlib.blake2b(ip.encode("ascii"), digest_size=16).digest()
        a, b = struct.unpack("<QQ", d)
        for i in range(self.k):
            pos = (a + i * (b | 1)) % self.m
            if not self.bits[pos >> 3] & (1 << (pos & 7)):
                return {"membership": "NO"}
        return {"membership": "MAYBE"}        # bloom hit is possible, not certain

    def info(self):
        return {"format": "L3BLOOM1", "entries": self.count, "bits": self.m, "hashes": self.k}


def load(path):
    data = path.read_bytes()
    if data[:8] == EXACT_MAGIC:
        return Exact(data)
    if data[:8] == BLOOM_MAGIC:
        return Bloom(data)
    raise ValueError("unrecognized file (not L3EXACT1 or L3BLOOM1)")


def update(path, url):
    """Download + verify, then atomically replace. On any failure the previous file is
    kept. No IP or query data is sent."""
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            with urllib.request.urlopen(url, timeout=60) as resp:
                total = 0
                while True:
                    chunk = resp.read(1 << 16)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > DOWNLOAD_LIMIT:
                        raise ValueError("download exceeds size limit")
                    f.write(chunk)
        raw = tmp.read_bytes()
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        load_bytes(raw)                       # verify before activating
        tmp.write_bytes(raw)
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def load_bytes(data):
    if data[:8] == EXACT_MAGIC:
        return Exact(data)
    if data[:8] == BLOOM_MAGIC:
        return Bloom(data)
    raise ValueError("unrecognized downloaded file")


def query(rows, idx, as_json):
    now = time.time()
    status = 0
    for line in rows:
        ip = line.strip()
        if not ip:
            continue
        v, st = parse_ipv4(ip)
        if st != "OK":
            r = {"ip": ip, "membership": st}
            status = 1
        else:
            r = {"ip": ip, **idx.lookup(v, now)}
        print(json.dumps(r) if as_json else f"{ip}\t{r['membership']}"
              + (f"\t{r.get('frequency_band','')}\t{r.get('observed_days','')}d/{r.get('observation_window_days','')}"
                 f"\tlast_seen~{r.get('last_seen_days_ago','')}d" if r.get("membership") == "MATCH" and "observed_days" in r else ""))
    return status


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("ips", nargs="*", metavar="IP")
    ap.add_argument("--bloom", type=Path, help="use a legacy L3BLOOM1 file instead of the exact index")
    ap.add_argument("--residential", action="store_true",
                    help="use the wider residential index (observed >=17 percent of days, all bands) instead of the always-on (>=83 percent) index")
    ap.add_argument("--index", type=Path, default=None,
                    help="exact index path (default: alwayson.exact, or residential.exact with --residential, beside this script)")
    ap.add_argument("--json", action="store_true")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--file", type=Path, help="UTF-8 file, one IPv4 per line")
    g.add_argument("--stdin", action="store_true")
    g.add_argument("--info", action="store_true")
    g.add_argument("--update", action="store_true", help="download the public snapshot and exit")
    args = ap.parse_args()

    if args.bloom and args.residential:
        ap.error("--bloom and --residential are mutually exclusive")
    if args.bloom:
        path, url = args.bloom, BLOOM_URL
    else:
        default_path = DEFAULT_RESIDENTIAL if args.residential else DEFAULT_EXACT
        path = args.index if args.index is not None else default_path
        url = RESIDENTIAL_URL if args.residential else EXACT_URL

    if args.ips and (args.file or args.stdin or args.info or args.update):
        ap.error("supply IP addresses or one of --file/--stdin/--info/--update")
    try:
        if args.update:
            update(path, url)
            print(json.dumps(load(path).info(), indent=None if args.json else 2))
            return 0
        if not path.exists():
            print(f"no data file: {path}\nrun: python3 {Path(sys.argv[0]).name} --update "
                  f"(or place alwayson.exact beside the script)", file=sys.stderr)
            return 2
        idx = load(path)
        if args.info:
            print(json.dumps(idx.info(), indent=None if args.json else 2))
            return 0
        if args.file:
            with args.file.open(encoding="utf-8-sig") as rows:
                return query(rows, idx, args.json)
        if args.stdin:
            return query(sys.stdin, idx, args.json)
        if not args.ips:
            ap.error("no IPs given")
        return query(args.ips, idx, args.json)
    except (OSError, ValueError, EOFError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
