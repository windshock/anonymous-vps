# resi-proxy — residential-proxy exit context service

An in-memory IP lookup service for the Layer3 Intel **residential-proxy data feed**,
running on the internal DFIRtx dev cluster. It answers "is this IPv4 a residential-proxy
exit, and what do we know about it?" and feeds ML-X's always-on-exit signal.

This is the **residential-proxy exit context** layer referenced from the top-level
[README](../../README.md#relay-egress-context-globalping-check-host-relay-user-agents):
a context/enrichment layer, **never a block list** — these are mostly real home lines with
proxyware installed, so a match must not drive an automated block (same principle as the
Globalping relay-egress set).

## What lives where (this is a PUBLIC repo)

- **Code is committed here** (no secrets): `app/bloom.py`, `app/refresh.py`, `app/server.py`,
  `Dockerfile`, templated `k8s/`.
- **The feed data never enters git** — 1.69 GB gzipped, daily. It is pulled into a cluster PVC
  and loaded into memory; only the service reads it.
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

- `app/refresh.py` — single daily puller; keeps the feed, builds the always-on bloom. HEAD/ETag
  skip, 24 h min-interval, 429-safe (keeps existing data on any failure).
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
- [ ] First real feed pull + ML-X sha256 bloom compare — at the next Layer3 window
  (2026-12-27 ~07:30 UTC), ML-X suspends `mlx-intel-bloom` beforehand
- [ ] Transition: ML-X repoints `INTEL_BLOOM` to our bloom; commit the Drive public link here

The cluster runs **no-build** (no private registry): public `python:3.12-slim` + `rclone/rclone`
images, code from a `resi-proxy-code` ConfigMap, numpy installed at pod start. The `Dockerfile`
is kept for a future registry-based build but is not what's deployed. Deploy steps:
[`k8s/README.md`](k8s/README.md).
