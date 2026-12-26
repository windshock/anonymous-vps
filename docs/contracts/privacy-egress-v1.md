# Producer–Consumer Data Contract — privacy-egress-v1

**Producer:** `anonymous-vps` (this repo) — sole collector/normalizer/validator/publisher of the
public Cloudflare + Apple privacy-egress intelligence.
**Consumer:** e.g. ML-X (`logx-ml-anomaly-detection`) — pulls the artifacts from `main` and matches
them against its own access logs. Classification *inference* (WARP candidate, Workers) stays on the
consumer side.

Context only — these artifacts are **never** a detection/block list and never enter
`generated/detection/`.

## Sources (public, free)

| id | url | parsed |
|---|---|---|
| `cf_geofeed` (A) | `https://api.cloudflare.com/local-ip-ranges.csv` | `cidr,country,…` |
| `apple_relay` (B) | `https://mask-api.icloud.com/egress-ip-ranges.csv` | `cidr,country,…` |
| `cf_proxy` (C) | `https://www.cloudflare.com/ips-v4` + `/ips-v6` | one CIDR per line (two upstreams) |
| `as13335` (D) | `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335` | RIPEstat JSON |

AS13335 is **not** a risk list; D is context so a consumer can reproduce its own classification.

## Artifacts (`generated/context/`)

| path | format | schema |
|---|---|---|
| `privacy-egress.csv` | CSV, RFC 4180 | `cidr,class,country,ip_version,source` |
| `privacy-egress-kr.csv` | CSV | same (country=KR subset) |
| `privacy-membership-v1.csv.gz` | gzip CSV (sorted content) | `cidr,source,country,ip_version` |
| `privacy-manifest-v1.json` | JSON | see below |
| `privacy-status-v1.json` | JSON | see below |

`privacy-egress.csv` classes (`CF_ALL = A ∪ C`): `APPLE_PRIVATE_RELAY = B − CF_ALL`,
`CF_APPLE_RELAY = B ∩ CF_ALL`, `CF_RESIDUAL = C − B`, `CF_GEOFEED_RESIDUAL = A − B`. Partially
overlapping Apple ranges are split at the exact boundary. (Full detail: `docs/relay/cloudflare.md`.)

### Membership (`privacy-membership-v1.csv.gz`)

Per-**source** origin, so the consumer can reconstruct A/B/C/D and run its own classifier.

- `source ∈ {cf_geofeed, apple_relay, cf_proxy, as13335}`.
- A CIDR/IP may appear under **several sources** — membership is preserved, not de-duplicated
  across sources. Collapse happens **only within one `(source, country, ip_version)`**.
- `country` carries A/B's origin country; `cf_proxy`/`as13335` leave it blank.
- `ip_version ∈ {v4, v6}`; CIDRs are canonical; individual IPs are never enumerated; the address
  set of each source is recoverable without loss.
- The **content** (ungzipped CSV) is the canonical identity: rows are sorted and the gzip header
  carries `mtime=0`, so `dataset_version` (sha256 of that CSV) is reproducible across platforms and
  change-detection keys on it. The gzip *container* bytes are reproducible only for a given zlib build;
  the manifest records each snapshot's exact `.gz` sha256 for integrity, so verify the artifact against
  the manifest from the same commit, and verify the ungzipped content against `dataset_version`.

Reproducing `mlx.cfexit.classify()` from membership: `A∩B → CF_APPLE_OVERLAP`, `B−A → APPLE_ONLY`,
`(A∩C)−B → CF_PROXY_INFRA`, `A−(B∪C) → CF_OTHER_EGRESS`, else `C∪D → CF_UNCLASSIFIED`, else `NON_CF`.

### Manifest (`privacy-manifest-v1.json`)

`schema_version` (=1), `dataset_version` (sha256 of the normalized membership CSV — reproducible,
content-based), `generated_at_utc`, `sources[]`, `artifacts[]`.

- `sources[]`: one entry per contract source, keyed `source`. `fetched_at_utc`, `record_count`,
  `ipv4_count`, `ipv6_count`, `success`. Single-upstream sources carry `url,last_modified,etag,sha256`;
  `cf_proxy` carries `upstreams:[{url,sha256,last_modified,etag,record_count}]` for its v4+v6 parts.
- `artifacts[]`: `path,sha256,size_bytes,row_count,compression`. **`sha256` of the membership
  artifact is over the gzip file bytes.**
- Contains **no git SHA** (the consumer records the commit SHA separately).
- The manifest is **committed only when the data changes**, so `generated_at_utc`/`fetched_at_utc`
  do not move on no-change days (no timestamp-only commits in the big artifacts).

### Status (`privacy-status-v1.json`) — per-run freshness

Committed **every run** (small file) so the consumer can anchor staleness on the real last-success
time even when the data is unchanged.

- `schema_version` (=1), `checked_at_utc`, `dataset_version` (= current manifest's), `manifest_sha256`.
- `sources[]`: `{source, last_attempt_at_utc, last_success_at_utc, success, sha256}`. On a source
  failure, `success=false` and `last_success_at_utc` keeps its previous value (`sha256` from the raw
  upstream; a list for `cf_proxy`).
- **Consumer stale anchor:** the oldest `last_success_at_utc` across sources; if the status file is
  missing/corrupt, fall back to the manifest's `fetched_at_utc`.

## Compatibility policy

- Existing columns are never removed or re-meant; new columns are appended; parse by **header name**.
- `source` enum meanings are stable; a breaking change ships under a `…-v2` path.
- Each snapshot's artifacts, manifest, and status are published together in one commit (status may
  also update alone on no-data-change days).

## Collection & validation

- Daily via `.github/workflows/privacy-egress.yml` (**04:47 UTC = 13:47 KST**).
- All four sources must fetch and parse; an HTTP error, an HTML error page served with 200, an empty
  parse, or an abnormal record-count shrink (< 50% of the last manifest) → the prior artifacts are
  kept and the run exits non-zero (failure is logged, not reported as success). The status file still
  records the failed attempt.
- Artifacts are validated as a set and published in one commit; detection outputs are never touched.

## Versioning

`schema_version = 1`. `dataset_version` identifies the data content; the consumer records the Git SHA
of the consumed commit out-of-band.
