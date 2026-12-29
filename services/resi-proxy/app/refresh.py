#!/usr/bin/env python3
"""Single daily puller for the Layer3 residential-proxy feed.

Keeps the downloaded feed on a PVC (the lookup server loads it into memory) and
from that same feed builds the always-on bloom (L3BLOOM1) on the shared NFS path
the ML-X alert pod reads. The feed data itself never enters git — 1.69 GB, daily.

Pull discipline (Layer3 allows one pull / 24 h, shared with ML-X until transition):
HEAD first (free) to skip unchanged feeds, honor a 24 h min-interval, and on any
download failure (e.g. 429 inside ML-X's window) keep existing data and exit 0.

From the same snapshot it also builds two exact indexes (L3EXACT1): the always-on
exact (percent_days_seen >= MIN_DAYS, ML-X's signal — unchanged) and a wider
residential index (>= RESIDENTIAL_MIN_PCT) whose per-IP metadata lets a reader label
observation-frequency bands. Both exact builds are isolated: a failure never fails the
refresh or the bloom.

Env: LAYER3_INTEL_API_KEY, INTEL_FEED_URL, PROVIDER_MAP_URL, FEED_PATH,
PROVIDER_MAP_PATH, BLOOM_OUT, EXACT_OUT, RESIDENTIAL_OUT, MIN_DAYS(=83),
RESIDENTIAL_MIN_PCT(=17), FPR(=0.01), MIN_INTERVAL_SEC(=86400).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bloom
import exact_build

FEED_URL = os.environ.get("INTEL_FEED_URL", "https://api.layer3intel.com/feed/v1/residential_proxies")
PROVIDER_MAP_URL = os.environ.get("PROVIDER_MAP_URL", "https://api.layer3intel.com/feed/v1/provider_map")
FEED_PATH = Path(os.environ.get("FEED_PATH", "/data/feed/residential_proxies.csv.gz"))
PROVIDER_MAP_PATH = Path(os.environ.get("PROVIDER_MAP_PATH", "/data/feed/provider_map.csv"))
BLOOM_OUT = Path(os.environ.get("BLOOM_OUT", "/work/intel/resi-proxy/alwayson.bloom"))
EXACT_OUT = Path(os.environ.get("EXACT_OUT", str(Path(os.environ.get("BLOOM_OUT", "/work/intel/resi-proxy/alwayson.bloom")).parent / "alwayson.exact")))
RESIDENTIAL_OUT = Path(os.environ.get("RESIDENTIAL_OUT", str(EXACT_OUT.parent / "residential.exact")))
MIN_DAYS = int(os.environ.get("MIN_DAYS", "83"))          # percent_days_seen >= 83 (~25 of 30 days)
RESIDENTIAL_MIN_PCT = int(os.environ.get("RESIDENTIAL_MIN_PCT", "17"))   # wider floor: occasional and up
FPR = float(os.environ.get("FPR", "0.01"))
MIN_INTERVAL = int(os.environ.get("MIN_INTERVAL_SEC", str(24 * 3600)))
TIMEOUT = int(os.environ.get("HTTP_TIMEOUT", "900"))


def _headers() -> dict:
    h = {"User-Agent": "resi-proxy-lookup/1.0"}
    key = os.environ.get("LAYER3_INTEL_API_KEY") or os.environ.get("LAYER3_API_KEY") or ""
    if key:
        h["Authorization"] = f"Bearer {key}"
    return h


def _head(url: str, headers: dict) -> dict:
    try:
        req = urllib.request.Request(url, headers=headers, method="HEAD")
        with urllib.request.urlopen(req, timeout=60) as r:
            return {"etag": r.headers.get("ETag"), "last_modified": r.headers.get("Last-Modified")}
    except Exception as e:  # noqa: BLE001
        print(f"HEAD {url} 실패({type(e).__name__}) — 변경 확인 없이 진행", file=sys.stderr)
        return {}


def _download(url: str, headers: dict, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=TIMEOUT) as r, tmp.open("wb") as f:
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            f.write(chunk)
    tmp.replace(dest)


def _publish_drive(feed: Path) -> None:
    """Optionally publish the raw feed to Google Drive (overwrite one file -> stable public
    link, constant quota). Opt-in via DRIVE_PUBLISH; the Layer3 license permits publishing.
    rclone remote/config come from a mounted Secret — no credentials in git."""
    if not os.environ.get("DRIVE_PUBLISH"):
        return
    conf = os.environ.get("RCLONE_CONF", "/etc/rclone/rclone.conf")
    remote = os.environ.get("DRIVE_REMOTE", "gdrive")
    dest = os.environ.get("DRIVE_PATH", "resi-proxy/residential_proxies.csv.gz")
    target = f"{remote}:{dest}"
    try:
        # copyto overwrites the same object: the public link stays fixed, quota stays ~one file.
        subprocess.run(["rclone", "--config", conf, "copyto", str(feed), target],
                       check=True, timeout=int(os.environ.get("DRIVE_TIMEOUT", "3600")))
        link = subprocess.run(["rclone", "--config", conf, "link", target],
                              capture_output=True, text=True, timeout=120)
        if link.returncode == 0:
            print(f"drive published: {target}  link={link.stdout.strip()}")
        else:
            print(f"drive uploaded: {target} (link 조회 실패: {link.stderr.strip()})")
    except FileNotFoundError:
        print("rclone 미설치 — drive publish 건너뜀", file=sys.stderr)
    except subprocess.CalledProcessError as e:
        print(f"drive publish 실패(rc={e.returncode}) — feed/bloom은 정상, 업로드만 보류", file=sys.stderr)
    except subprocess.TimeoutExpired:
        print("drive publish 타임아웃 — 업로드만 보류", file=sys.stderr)


def _http_to_iso(s: str | None) -> str:
    if not s:
        return ""
    try:
        import email.utils
        dt = email.utils.parsedate_to_datetime(s)
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(dt.timestamp()))
    except Exception:  # noqa: BLE001
        return ""


def _build_exact(src_sha: str, slm: str) -> None:
    """Build the always-on exact index alongside the bloom from the same feed snapshot.
    Isolated: a failure here never fails the refresh or the bloom (the existing contract)."""
    try:
        exact_build.build_exact(
            FEED_PATH, EXACT_OUT, EXACT_OUT.parent / (EXACT_OUT.name + ".feed.json"),
            source_sha256=src_sha, source_last_modified=slm)
    except Exception as e:  # noqa: BLE001
        print(f"exact index 생성 실패({type(e).__name__}: {e}) — bloom 정상, exact만 보류", file=sys.stderr)


def _build_residential(src_sha: str, slm: str) -> None:
    """Build the wider residential index (percent_days_seen >= RESIDENTIAL_MIN_PCT) with band
    metadata, from the SAME feed snapshot/source_sha256 as the bloom + always-on exact.
    Isolated: a failure here never fails the refresh, the bloom, or the always-on exact."""
    try:
        exact_build.build_exact(
            FEED_PATH, RESIDENTIAL_OUT, RESIDENTIAL_OUT.parent / (RESIDENTIAL_OUT.name + ".feed.json"),
            source_sha256=src_sha, source_last_modified=slm, min_pct=RESIDENTIAL_MIN_PCT)
    except Exception as e:  # noqa: BLE001
        print(f"residential index 생성 실패({type(e).__name__}: {e}) — bloom/always-on 정상, residential만 보류", file=sys.stderr)


def _build(feed: Path, out: Path) -> int:
    added = bloom.build_bloom(feed, out, min_days=MIN_DAYS, fpr=FPR,
                              ip_field="ip", days_field="percent_days_seen")
    if added == 0:
        print(f"always-on(>= {MIN_DAYS}) 0건 — bloom 생성 안 함(필드/포맷 확인)", file=sys.stderr)
        return 3
    print(f"bloom: {added:,} IP -> {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Pull Layer3 feed (single puller) + build always-on bloom")
    ap.add_argument("--force", action="store_true", help="ignore unchanged/min-interval guards")
    ap.add_argument("--bloom-only", action="store_true", help="rebuild bloom from the existing feed, no pull")
    ap.add_argument("--exact-only", action="store_true", help="rebuild the always-on exact index from the existing feed, no pull")
    ap.add_argument("--residential-only", action="store_true", help="rebuild the wider residential index from the existing feed, no pull")
    args = ap.parse_args()

    meta_path = BLOOM_OUT.parent / (BLOOM_OUT.name + ".feed.json")
    prev = json.loads(meta_path.read_text()) if meta_path.exists() else {}

    if args.bloom_only:
        if not FEED_PATH.exists():
            print(f"feed 없음: {FEED_PATH}", file=sys.stderr)
            return 2
        return _build(FEED_PATH, BLOOM_OUT)

    if args.exact_only:
        if not FEED_PATH.exists():
            print(f"feed 없음: {FEED_PATH}", file=sys.stderr)
            return 2
        _build_exact(exact_build.file_sha256(FEED_PATH), _http_to_iso(prev.get("source_last_modified")))
        return 0

    if args.residential_only:
        if not FEED_PATH.exists():
            print(f"feed 없음: {FEED_PATH}", file=sys.stderr)
            return 2
        _build_residential(exact_build.file_sha256(FEED_PATH), _http_to_iso(prev.get("source_last_modified")))
        return 0

    headers = _headers()
    meta = _head(FEED_URL, headers)
    if not args.force:
        if meta and prev and (meta.get("etag"), meta.get("last_modified")) == (prev.get("etag"), prev.get("last_modified")) and FEED_PATH.exists():
            print(f"feed 변경 없음(Last-Modified {meta.get('last_modified')}) — pull 생략")
            return 0
        age = time.time() - prev.get("pulled_at", 0)
        if FEED_PATH.exists() and age < MIN_INTERVAL:
            print(f"직전 pull 뒤 {age/3600:.1f}h < {MIN_INTERVAL/3600:.0f}h — pull 보류(기존 유지)")
            return 0

    try:
        _download(FEED_URL, headers, FEED_PATH)
    except Exception as e:  # noqa: BLE001
        code = getattr(e, "code", None)
        if FEED_PATH.exists():
            print(f"feed 다운로드 실패({type(e).__name__}{f' {code}' if code else ''}) — 기존 유지", file=sys.stderr)
            return 0  # e.g. 429 while the 24h window is still ML-X's
        print(f"feed 다운로드 실패, 기존 없음: {type(e).__name__}{f' {code}' if code else ''}", file=sys.stderr)
        return 4
    try:
        _download(PROVIDER_MAP_URL, headers, PROVIDER_MAP_PATH)
    except Exception as e:  # noqa: BLE001
        print(f"provider_map 다운로드 실패({type(e).__name__}) — 계속", file=sys.stderr)

    rc = _build(FEED_PATH, BLOOM_OUT)
    if rc == 0:
        src_sha = exact_build.file_sha256(FEED_PATH)   # same snapshot for bloom + exact
        slm = _http_to_iso(meta.get("last_modified"))
        meta_path.write_text(json.dumps({**meta, "pulled_at": time.time(),
                                         "source_sha256": src_sha, "source_last_modified": slm}))
        _publish_drive(FEED_PATH)      # opt-in; failure here doesn't fail the refresh
        _build_exact(src_sha, slm)     # additive; isolated from bloom/refresh success
        _build_residential(src_sha, slm)  # additive; isolated from bloom/always-on/refresh
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
