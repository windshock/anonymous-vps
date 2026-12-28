# Residential-proxy Exact Index — data contract v1

Producer: `anonymous-vps`. Consumers: ML-X (`logx-ml-anomaly-detection`) and the public
offline CLI (`scripts/proxy_check.py`). Status: **v1, frozen** by both-repo owner approval
and mutual producer/consumer agreement (ML-X CONTRACT_ACCEPTED, 2026-12-28). A breaking
change ships as v2 (new `version`), never by re-meaning v1 bytes.

The exact index is published **alongside** the existing Bloom filter — it does not replace
or rename any existing artifact.

## 1. Artifacts

| path | kind | status |
|---|---|---|
| `residential_proxies.csv.gz` | source feed | kept |
| `alwayson.bloom` | L3BLOOM1 membership | kept |
| `alwayson.bloom.feed.json` | bloom metadata | kept |
| `alwayson.exact` | L3EXACT1 (metadata profile) | new |
| `alwayson.exact.gz` | gzip of `alwayson.exact` for public download | new |
| `alwayson.exact.feed.json` | exact contract/metadata | new |

Each refresh cycle, the Bloom and the exact index are built from **the same source feed
snapshot** and record the **same `source_sha256`** in both `feed.json` files, so the shadow
cross-table (§4) is meaningful. Legacy filenames and byte contents never change meaning.

## 2. Format `L3EXACT1`, version 1 (reference: `scripts/exact_index.py`)

All integers little-endian. `L3EXACTM1` is **not** a separate format — it is the name of
the metadata profile (same magic, `FLAG_META` set).

### Header — 72 bytes, `struct "<8sHHQBBHQQ32s"`

| field | type | meaning |
|---|---|---|
| `magic` | 8s | `b"L3EXACT1"` |
| `version` | u16 | `1` |
| `flags` | u16 | bit0 = `FLAG_META` (metadata block present); other bits reserved, must be 0 |
| `entry_count` | u64 | number of unique IPv4 addresses `n` |
| `min_days` | u8 | selection threshold in feed-days (25) |
| `window_days` | u8 | observation window (30) |
| `reserved` | u16 | **must be 0** (reader rejects non-zero) |
| `generated_at` | u64 | epoch seconds UTC the index was built |
| `reference_at` | u64 | epoch seconds UTC `last_seen_days_ago` is measured from (feed's newest observation) |
| `src_sha256` | 32s | sha256 of the source feed file |

### Body

| block | type | size | notes |
|---|---|---|---|
| prefix offsets | u32 | 65537 | cumulative, `off[0]==0`, non-decreasing, `off[65536]==n`, all ≤ `n`; `/16` p → suffixes `[off[p]:off[p+1]]` |
| suffixes | u16 | `n` | low 16 bits, ascending within each `/16` slice |
| percent | u8 | `n` | `[FLAG_META]` `percent_days_seen`, 0..100, raw from feed |
| days_ago | u8 | `n` | `[FLAG_META]` last-seen age in days at `reference_at`, 0..255 (255 = ≥255 / unknown) |

### Trailer

| field | type | meaning |
|---|---|---|
| `body_sha256` | 32s | sha256 of every byte before the trailer |

**Selection (canonical):** `percent_days_seen >= 83`. `min_days=25` is the derived
feed-day equivalent; `observed_days` returned on lookup is an **estimate** from percent
(`round(percent*window/100)`), not an authoritative day count — the raw `percent_days_seen`
is preserved so a consumer can re-derive if the provider's rule changes.

**Missing/edge values:** `days_ago==255` means "≥255 days or unknown"; `percent` is always
present when `FLAG_META`. IPv6 is not representable (address_family IPv4).

**Version compatibility:** a reader accepts only `magic==L3EXACT1`, `version==1`, no
unknown flag bits, `reserved==0`, and an exact file length; anything else is rejected (not
silently downgraded). New fields → `version=2`.

## 3. Integrity & activation

The reader validates, **once at load** (not per lookup): magic, version, known flags,
`reserved==0`, exact length, the prefix offset table (`off[0]==0`, monotonic, in range,
`off[65536]==n`), metadata value ranges, and the trailing `body_sha256`. A file that fails
any check is **refused**, so a corrupt download never activates and the last good index is
kept (`data_status=CORRUPT` + warning). The producer writes a temp file and `rename`s it
(atomic); readers detect the mtime/inode change. The checksum proves the bytes are
internally consistent; it does **not** prove who produced them.

## 4. `*.feed.json`

```json
{
  "schema_version": 1,
  "format": "L3EXACT1",
  "profile": "L3EXACTM1",
  "has_metadata": true,
  "source": "Layer3 Intel",
  "address_family": "IPv4",
  "entry_count": 5270115,
  "observation_window_days": 30,
  "min_percent_days_seen": 83,
  "min_observed_days": 25,
  "reference_at": "<UTC>", "generated_at": "<UTC>", "source_last_modified": "<UTC>",
  "source_sha256": "<hex>", "index_sha256": "<hex>", "compressed_sha256": "<hex>",
  "index_bytes": 21342712, "compressed_bytes": 12328598
}
```

`source_last_modified` lets a consumer tell "vendor did not regenerate" (reference_at
unchanged, feed unchanged) from "production failure". Numbers are per-snapshot.

## 5. Lookup result contract

`membership` ∈ `MATCH` (in the published exact set) · `NO` (absent from this snapshot) ·
`MAYBE` (Bloom only) · `INVALID` (bad IP) · `UNSUPPORTED` (IPv6 etc.) · `UNKNOWN` (data
failure — never report a data failure as `NO`). A separate `data_status` ∈ `FRESH` ·
`STALE` · `UNAVAILABLE` · `CORRUPT` carries freshness (consumer policy: ML-X uses
`reference_at` age > 36 h → STALE, > 72 h → STALE + warn). On `MATCH` with metadata:
`percent_days_seen` (raw), `observed_days` (estimate), `observation_window_days`,
`last_seen_days_ago` (aged from `reference_at` to the query time, UTC, day-granular →
approximate), `snapshot_at`. Freshness of the observation and the file's build time are
distinct and not conflated.

## 6. Consumer config (ML-X convention)

`INTEL_EXACT=<path>` (default `/work/intel/resi-proxy/alwayson.exact`),
`INTEL_EXIT_MODE=bloom|shadow|exact|fallback` (default `bloom`; `shadow` during validation),
`INTEL_BLOOM` kept. On `fallback`/`bloom`, a Bloom hit is `MAYBE`, never presented as
`MATCH`.
