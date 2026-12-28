#!/usr/bin/env python3
"""Local IPv4 membership checks for anonymous-vps L3BLOOM1 snapshots."""
import argparse
import hashlib
import http.client
import ipaddress
import json
import mmap
import os
from pathlib import Path
import struct
import sys
import tempfile
import urllib.request
from contextlib import contextmanager

URL = "https://drive.usercontent.google.com/download?id=120dUDbjjPvqZD3zRmj5F7OXmf33I6yzA&export=download&confirm=t"
HEADER = struct.Struct("<8sQIQI")
DEFAULT = Path(__file__).resolve().with_name("alwayson.bloom")
LIMIT = 128 * 1024 * 1024


@contextmanager
def snapshot(path):
    with path.open("rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size <= HEADER.size:
            raise ValueError("empty or truncated Bloom file")
        magic, bits, k, count, pct = HEADER.unpack(f.read(HEADER.size))
        if (magic != b"L3BLOOM1" or bits != (size - HEADER.size) * 8
                or not 1 <= k <= 64 or not count or not 0 <= pct <= 100):
            raise ValueError("invalid L3BLOOM1 header or file length")
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            yield buf, dict(format="L3BLOOM1", entries=count, bits=bits,
                            hashes=k, min_percent_days_seen=pct, bytes=size)


def check(buf, info, ip):
    digest = hashlib.blake2b(ip.encode("ascii"), digest_size=16).digest()
    a, b = struct.unpack("<QQ", digest)
    for i in range(info["hashes"]):
        pos = (a + i * (b | 1)) % info["bits"]
        if not buf[HEADER.size + pos // 8] & (1 << (pos % 8)):
            return "NO"
    return "MAYBE"


def update(path):
    # Explicit downloads only. No IP or query data is sent.
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            with urllib.request.urlopen(URL, timeout=30) as response:
                while True:
                    chunk = response.read(65536)
                    if not chunk:
                        break
                    if f.tell() + len(chunk) > LIMIT:
                        raise ValueError("download exceeds size limit")
                    f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
        with snapshot(tmp) as (_, info):
            if info["min_percent_days_seen"] != 83:
                raise ValueError("unexpected feed threshold")
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def query(rows, buf, info, as_json):
    status = 0
    for line in rows:
        ip = line.strip()
        if not ip:
            continue
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            verdict = "INVALID"
        else:
            verdict = check(buf, info, str(address)) if address.version == 4 else "UNSUPPORTED"
        if verdict in ("INVALID", "UNSUPPORTED"):
            status = 1
        print(json.dumps({"ip": ip, "result": verdict}) if as_json else ip + "\t" + verdict)
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ips", nargs="*", metavar="IP")
    parser.add_argument("--bloom", type=Path, default=DEFAULT, help="default: alwayson.bloom beside this script")
    parser.add_argument("--json", action="store_true", help="one JSON object per line")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--file", type=Path, help="UTF-8 file, one IPv4 per line")
    mode.add_argument("--stdin", action="store_true")
    mode.add_argument("--info", action="store_true", help="show local header")
    mode.add_argument("--update", action="store_true", help="download the public Google Drive snapshot and exit")
    args = parser.parse_args()
    if bool(args.ips) == bool(args.file or args.stdin or args.info or args.update):
        parser.error("supply IP addresses or one of --file, --stdin, --info, --update")
    try:
        if args.update:
            update(args.bloom)
        with snapshot(args.bloom) as (buf, info):
            if args.info or args.update:
                print(json.dumps(info, indent=None if args.json else 2))
                return 0
            if args.file:
                with args.file.open(encoding="utf-8-sig") as rows:
                    return query(rows, buf, info, args.json)
            return query(sys.stdin if args.stdin else args.ips, buf, info, args.json)
    except (OSError, ValueError, EOFError, http.client.HTTPException) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
