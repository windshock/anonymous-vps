# resi-proxy — residential-proxy exit context service

An in-memory IP lookup service for the Layer3 Intel **residential-proxy data feed**,
running on the internal DFIRtx dev cluster. It answers "is this IPv4 a residential-proxy
exit, and what do we know about it?" and feeds ML-X's always-on-exit signal.

This is the **residential-proxy exit context** layer referenced from the top-level
[README](../../README.md#relay-egress-context-globalping-check-host-relay-user-agents):
a context/enrichment layer, **never a block list** — these are mostly real home lines with
proxyware installed, so a match must not drive an automated block (same principle as the
Globalping relay-egress set).

## Offline IP lookup

Save [proxy_check.py](../../scripts/proxy_check.py) and the exact index [alwayson.exact](https://drive.google.com/open?id=19Eau09h4pjmMT9q-hcYDAjYqHL5p3HHp) (decompressed) in the same folder — or run `python3 proxy_check.py --update` to download it. Use Python 3.10+ and the standard library. No API key, full CSV feed or running server is required.

The default `alwayson.exact` is the **always-on** band only (seen on ≥83% of the last 30 days). To match exits across every band — e.g. to find attacker IPs that are only occasional residential proxies — add `--residential`, which uses the wider `residential.exact` index (floor ≥17%, ~27 M IP, ~78 MB): `python3 proxy_check.py --residential --update` once, then `--residential` on each query.

Open a terminal in that folder. Replace the documentation address below with the IPv4 address you want to investigate.

```bash
python3 proxy_check.py --info
python3 proxy_check.py 192.0.2.1
python3 proxy_check.py 192.0.2.1 192.0.2.2 --json
python3 proxy_check.py --residential --file ips.txt   # all bands (occasional and up)
```

On Windows use `py -3` in place of `python3`. The legacy Bloom filter still works with `--bloom /path/to/alwayson.bloom`.

### Read the result

- **MATCH** means the address is in the published snapshot. The JSON carries `percent_days_seen`, a `frequency_band`, an estimated `observed_days` (e.g. "29 of 30"), `last_seen_days_ago` (aged to the query time, day granularity), and `data_status` (FRESH/STALE). Exact membership against the published snapshot, with no Bloom-filter false positives.
  - **`frequency_band`** reports how often the exit was seen over the 30-day window: `always-on` (≥83%), `frequent` (50–82%), `occasional` (17–49%), `rare` (<17%). It is **context, not severity** — a higher band only means more days seen, never "more malicious".
- **NO** means the address is absent from **this** index/snapshot — **not** proof it is not a proxy. The default `alwayson.exact` holds only the `always-on` band, so a frequent/occasional exit reads NO against it. Run with `--residential` (the `residential.exact` index, floor ≥17%) to see the lower bands; an address can still be a rarer or brand-new proxy below even that floor.
- **INVALID** means the input could not be parsed. **UNSUPPORTED** means IPv6.
- With `--bloom`, a possible match is **MAYBE** (target false-positive rate 1% among nonmembers), not MATCH.

The publisher selects addresses with `percent_days_seen >= 83` over the last 30 days. A match is infrastructure context — it cannot identify a user or confirm malicious activity, and reflects one dated snapshot.

### Check a list

Supply one IPv4 address per line. Blank lines are ignored. Output is tab-separated by default. Add `--json` for JSON Lines.

```bash
python3 proxy_check.py --file ips.txt --json > results.jsonl
printf '192.0.2.1\n192.0.2.2\n' | python3 proxy_check.py --stdin
```

Exit status 0 means processing succeeded, 1 indicates at least one invalid or unsupported address, and a nonzero status otherwise indicates an input, file or update error. MATCH and NO are both successful lookups.

### Refresh the snapshot

Only the explicit command below contacts Google Drive. Run it separately from any query. It verifies the downloaded index (header, length, prefix table, metadata ranges and the trailing sha256) before activating it, and keeps the previous copy if the download or verification fails. It does not verify publisher signatures.

```bash
python3 proxy_check.py --update
```

If Google Drive blocks the download, use the [public mirror](#public-mirror-google-drive). The [feed metadata](https://drive.google.com/open?id=1xS20yXVaso6igRg9T4cSOBTO0ph_hWV2) carries the published `reference_at`; the local header's `data_status` alone cannot establish freshness. The publisher refreshes daily and keeps an older snapshot when a refresh fails.

For the full feed and HTTP lookup service, see below.

## What lives where (this is a PUBLIC repo)

- **Code is committed here** (no secrets): `app/bloom.py`, `app/refresh.py`, `app/server.py`,
  `Dockerfile`, templated `k8s/`.
- **The feed data never enters git** — 1.69 GB gzipped, daily. It is pulled into a cluster PVC
  and mirrored to [Google Drive](#public-mirror-google-drive) outside Git.
- **No internal infra identifiers in git** — the k8s manifest uses `__PLACEHOLDERS__` for the
  NFS server/export, worker node, registry, image tag, and NodePort; real values come from a
  private untracked overlay at deploy (see `k8s/README.md`).
- **No API key in git** — the Layer3 key is a cluster Secret created from `~/Downloads/.env`.
- **Public mirror on Google Drive** — each refresh mirrors the raw feed **and** the always-on
  bloom (`gdrive:resi-proxy/residential_proxies.csv.gz`, `…/alwayson.bloom` + `.feed.json`) to a
  public Drive folder (the Layer3 license explicitly permits resell/publish). Each file is
  overwritten in place, so the public links are stable and Drive quota stays ~one feed. The rclone
  credential is a cluster Secret (`resi-proxy-rclone`), never in git.
- **Bloom builder is an independent reimplementation** of ML-X's `L3BLOOM1` format (so their
  private builder is not copied into this public repo); byte-exactness is proven by
  sha256-comparing output against their builder on identical input, and against their live
  bloom at deploy.

## Architecture

```
Layer3 feed (api.layer3intel.com)  ──daily pull (single puller)──▶  resi-proxy
  residential_proxies.csv.gz 1.69GB                                  ├─ in-memory lookup ─▶ HTTP /lookup  (investigation / card detail)
  provider_map.csv                                                   └─ always-on bloom file ─▶ shared NFS ─▶ ML-X alert pod (reads file, every 2 min)
```

- `app/refresh.py` — single daily puller; keeps the feed, builds the always-on bloom and, from the
  same snapshot (same `source_sha256`), two exact indexes: `alwayson.exact` (≥83%) and the wider
  `residential.exact` (≥17%, all bands). HEAD/ETag skip, 24 h min-interval, 429-safe (keeps existing
  data on any failure); the exact builds are isolated — a failure never fails the bloom or the refresh.
- `app/server.py` — loads the feed into compact sorted arrays (numpy); `GET /lookup?ip=`,
  `/healthz`, `/stats`; reloads when the feed mtime changes.
- `app/bloom.py` — `L3BLOOM1` builder (`percent_days_seen >= 83`, FP 0.01, blake2b double-hash).

## Integration contract with ML-X (logx-ml-anomaly-detection)

| Item | Agreement |
|---|---|
| Pull ownership | resi-proxy is the single daily puller (24 h limit) |
| ML-X runtime dep | a **file** (always-on bloom), read every 2 min — not our HTTP |
| Bloom format | byte-exact with ML-X's `L3BLOOM1` reader (sha256-verified) |
| Bloom output | shared NFS `…/mlx/mlx-mlx-work/intel/resi-proxy/alwayson.bloom` (pod `/work/…`), atomic replace, + `.feed.json` meta |
| First load | ML-X's 2026-12-26 pull drops `feed.csv.gz` on the shared NFS; we load that, then take over pulling |
| API key | separate Secret in our namespace from `LAYER3_INTEL_API_KEY`; ML-X does not share theirs |
| Transition | we run ≥1 day of clean pull+bloom → ML-X suspends their puller + repoints `INTEL_BLOOM` to our file |

## Status (2026-12-26)

- [x] Code (bloom/refresh/server), templated k8s — integrated here
- [x] Bloom byte-exactness proven vs ML-X builder (sha256, synthetic input)
- [x] **Deployed to the cluster (ns `resi-proxy`) and validated end-to-end** against a synthetic
  feed (`/lookup` correct); registered in `~/AGENTS.md`
- [x] Google Drive publish path verified (test upload + public link)
- [x] First real feed pull + ML-X sha256 bloom compare — done 2026-12-27 (ML-X suspended
  `mlx-intel-bloom`; our daily pull built the bloom; ML-X rebuilt from the same feed → byte-exact)
- [x] Transition: ML-X repointed `INTEL_BLOOM` to our bloom (ML-X commit `080b09c`); public Drive
  links published below ([Public mirror](#public-mirror-google-drive))

The cluster runs **no-build** (no private registry): public `python:3.12-slim` + `rclone/rclone`
images, code from a `resi-proxy-code` ConfigMap, numpy installed at pod start. The `Dockerfile`
is kept for a future registry-based build but is not what's deployed. Deploy steps:
[`k8s/README.md`](k8s/README.md).

## Public mirror (Google Drive)

Each daily refresh mirrors the raw feed and the always-on bloom to a public Google Drive folder.
The files are **overwritten in place**, so these links are stable and always point at the latest:

| File | Public link | What it is |
|---|---|---|
| `residential_proxies.csv.gz` | https://drive.google.com/open?id=1LpNebS3QoQnrQs0uuacKIVTl7XiNszJE | raw Layer3 residential-proxy feed (gzip CSV: `ip,last_seen,percent_days_seen,data_sources`) |
| `alwayson.bloom` | https://drive.google.com/open?id=120dUDbjjPvqZD3zRmj5F7OXmf33I6yzA | always-on bloom filter (format below) |
| `alwayson.bloom.feed.json` | https://drive.google.com/open?id=1jgypdbtNnDifWK8nMgXNvx44JrFPI0PK | bloom metadata (source feed `last_modified`, record count, params) |
| `alwayson.exact.gz` | https://drive.google.com/open?id=19Eau09h4pjmMT9q-hcYDAjYqHL5p3HHp | exact IPv4 index + observation metadata (L3EXACT1, gzip) — the default for `proxy_check.py` (always-on band, `percent_days_seen >= 83`, ~5.26 M IP, ~12 MB) |
| `alwayson.exact.feed.json` | https://drive.google.com/open?id=1xS20yXVaso6igRg9T4cSOBTO0ph_hWV2 | exact index metadata (`source_sha256`, `reference_at`, counts) |
| `residential.exact.gz` | https://drive.google.com/open?id=1lS-q1x2odgi3SrRvTY5Lskyd1YEML2aY | **wider** exact index (L3EXACT1, gzip): same format, lower floor (`percent_days_seen >= 17`, ~27.1 M IP, ~78 MB). Covers the frequent/occasional bands the always-on index omits — use with `proxy_check.py --residential` |
| `residential.exact.feed.json` | https://drive.google.com/open?id=1HmkR0707sqM2WCf_n9AW_JRESjowpGni | residential index metadata (same `source_sha256` as the always-on pair) |

- **Cadence:** refreshed **once per day**; a published file can lag the Layer3 source by up to
  **~24 h** (single daily pull, and on a pull failure the previous data is kept).
- **License:** the Layer3 Intel **Data Feed license explicitly permits redistribution/publication**,
  which is why this mirror is public. This does not extend to any other intel source.
- **Context, not a block list.** A listed IP means "seen as a residential-proxy exit in roughly the
  last 30 days" — mostly real home lines running proxyware. Use it to *explain* a source IP in an
  investigation, never to drive an automated block.
- **Bloom format `L3BLOOM1`.** A bloom filter over the IPv4 addresses with `percent_days_seen >= 83`
  (about 25 of the last 30 days), target false-positive rate 0.01, blake2b double-hashing; the
  companion `.feed.json` records which feed snapshot it was built from. Our `alwayson.bloom` is
  byte-identical to ML-X's own `L3BLOOM1` build from the same feed (sha256-verified), so either side
  can reproduce it.
