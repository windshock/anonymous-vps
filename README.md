# Anonymous VPS Intelligence

Trace a source IP from an access log to the evidence behind it. Look up the hosting network,
check for a public relay or privacy service, and see whether the address appeared in a documented incident.

[Choose a dataset](#choose-a-dataset) · [Integration guide](#downstream-data-contract) · [Build locally](#pipeline) · [Roadmap](#roadmap) · [Change history](CHANGELOG.md)

## Check a residential proxy IP locally

Use [proxy_check.py](scripts/proxy_check.py) with Python 3.10+ to check IPv4 addresses against an
**exact** index of frequent residential-proxy exits — exact membership plus, per address, how often
it was observed and how recently. Standard library only, single file; no API key, no lookup server,
and no third-party Python dependency for lookups.

```bash
curl -fsSLO https://raw.githubusercontent.com/windshock/anonymous-vps/main/scripts/proxy_check.py
python3 proxy_check.py --update              # ~12.3 MB download (public Google Drive)
python3 proxy_check.py 192.0.2.1
python3 proxy_check.py --residential --update # wider index, all bands (~78 MB)
```

Only `--update` contacts the network; queries stay on your machine. For offline setup, put
[alwayson.exact](https://drive.google.com/open?id=19Eau09h4pjmMT9q-hcYDAjYqHL5p3HHp) (decompressed)
beside the script.

- **MATCH** — in the published snapshot, with `percent_days_seen`, a `frequency_band`, an estimate
  of days observed, and `last_seen_days_ago`. Exact membership checks against the published snapshot,
  with no Bloom-filter false positives. The band — `always-on` (≥83% of days), `frequent` (50–82%),
  `occasional` (17–49%), `rare` (<17%) — is context, not severity. It is still infrastructure, not a
  verdict — verify the observation time and request behavior before acting; a match is never grounds
  for an automatic block.
- **NO** — absent from **this** index, which is not proof the IP is not a proxy. The default index
  holds only the `always-on` band, so lower-band exits read NO there; add `--residential` to check
  the wider index (all bands, floor ≥17%) when you need to match occasional proxies too.

The default snapshot holds **5.27 million always-on entries (~12.3 MB compressed)**, IPv4 addresses
observed on at least 83% of the last 30 days; `--residential` adds a wider index of **~27 million
entries (~78 MB)** down to 17%. Both refresh daily from the same feed snapshot; counts and dates
change with each one (`--info` shows the reference time). The filter cannot identify a user or confirm
malicious activity, and reflects one dated snapshot. The legacy Bloom filter still works with
`--bloom alwayson.bloom` (returns MAYBE for a possible match).

[Batch queries, JSON output and updates](services/resi-proxy/#offline-ip-lookup) · [Full feed and metadata](services/resi-proxy/#public-mirror-google-drive)

## Architecture

Three collection paths publish data through GitHub. A separate daily refresh publishes the
residential proxy feed and its compact filter through Google Drive.

```mermaid
flowchart TD
    H["Providers, ASNs and incidents"] --> V["Validate evidence"]
    R["Globalping and Check-Host"] --> O["Record relay observations"]
    P["Cloudflare, Apple and RIPEstat"] --> M["Compute CIDR overlaps"]
    V --> D["Hosting ranges and incident data"]
    O --> E["Timestamped relay IPs"]
    M --> F["Privacy labels and membership"]
    D --> G["GitHub snapshot"]
    E --> G
    F --> G
    G --> C["Local IP lookup"]
    L["Layer3 residential proxy feed"] --> S["Residential proxy service"]
    L --> B["Daily Bloom filter"]
    B --> Q["Offline IPv4 check"]
    Q --> A
    S -.-> C
    C --> A["Investigate a request"]
    W["Access logs"] --> A

    classDef source fill:#eef2ff,stroke:#6366b0,color:#20264f
    classDef artifact fill:#e5f6f1,stroke:#258475,color:#104b43
    classDef review fill:#fff1d6,stroke:#b17c22,color:#633b08
    class H,R,P,L,W source
    class D,E,F,G artifact
    class A review
```

**What crosses the boundary?** The public files describe networks, observed exits and incidents.
Consumers such as ML-X join those records to request behavior locally. Access logs stay with the
consumer. The optional [residential proxy service](services/resi-proxy/) keeps the feed outside Git.

**Example.** An IP matches both Cloudflare's geofeed and Apple's relay list. Keep both
observations. The overlap supports a `CF_APPLE_RELAY` label. Identifying the person who sent
a request or deciding whether to block it requires separate evidence.

## Choose a dataset

| Question | Start here | What a match tells you |
|---|---|---|
| Has this exact IP appeared in an incident? | [Incident IOCs](generated/detection/incident-iocs.csv) | Evidence for the listed IP and incident |
| Is there evidence for a wider range? | [High-risk CIDRs](generated/detection/high-risk-cidrs.csv) | The range passed the [promotion policy](#conservative-promotion-rules) |
| Is the IP in a tracked hosting network? | [Provider ranges](generated/detection/provider-ranges.csv) | A provider and ASN association for investigation |
| Could a public probe have sent the request? | [Globalping](data/relay/globalping-egress.csv) · [Check-Host](data/relay/checkhost-egress.csv) | An observed probe exit at a recorded time |
| Does the IP fall in Apple or Cloudflare ranges? | [Global CSV](generated/context/privacy-egress.csv) · [KR subset](generated/context/privacy-egress-kr.csv) | One or more range labels, explained [below](#privacy-and-shared-egress) |
| Which source lists contain the IP? | [IPv4 and IPv6 membership](generated/context/privacy-membership-v1.csv.gz) | Independent membership in four source lists, including AS13335 |
| Has a residential proxy feed observed the IP? | [Residential proxy service](services/resi-proxy/) | Use the [offline CLI](#check-a-residential-proxy-ip-locally) for frequent exits or check the full feed for other observations. |

For automated ingestion, start with the [downstream data contract](#downstream-data-contract).
See the [changelog](CHANGELOG.md) for release history.

## Roadmap

**Which network did this IP belong to when the request arrived, and what evidence supports that answer?**
The current [privacy contract](docs/contracts/privacy-egress-v1.md) preserves source membership
for a snapshot. The next steps are to verify more hosting relationships, make past snapshots
searchable and measure whether the extra evidence improves investigations.

These are planned milestones in priority order. Each issue tracks its own acceptance criteria and progress.

| Priority | Work item | Intended outcome |
|---|---|---|
| **P0** | [#5 Multiple ASNs and IPv6](https://github.com/windshock/anonymous-vps/issues/5) | Retain every supported provider–ASN link and cover both address families. |
| **P0** | [#6 RDAP verification](https://github.com/windshock/anonymous-vps/issues/6) | Trace registration claims to registry evidence and flag conflicting ownership records. |
| **P1** | [#7 Versioned feed contracts](https://github.com/windshock/anonymous-vps/issues/7) | Extend checksums, freshness and compatibility guarantees to hosting, incident and relay data. |
| **P1** | [#8 Historical lookup](https://github.com/windshock/anonymous-vps/issues/8) | Reconstruct what was known at the time of a request and flag gaps in coverage. |
| **P1** | [#9 Local CLI](https://github.com/windshock/anonymous-vps/issues/9) | Look up an IP offline, inspect its history and compare snapshots. |
| **P2** | [#10 Tor, VPN and public proxy feeds](https://github.com/windshock/anonymous-vps/issues/10) | Measure coverage, overlap and observation lifetime before adopting new sources. |
| **P2** | [#11 Detection value with ML-X](https://github.com/windshock/anonymous-vps/issues/11) | Measure the benefit of each feed against behavior alone at a fixed alert budget. |
| **P3** | [#12 Infrastructure relationships](https://github.com/windshock/anonymous-vps/issues/12) | Explain how a brand, operator, reseller, ASN and prefix were linked on a given date. |
| **P3** | [#13 Candidate discovery](https://github.com/windshock/anonymous-vps/issues/13) | Extend human review to new relay and privacy services without automatic promotion. |

**How the work fits together.** The feed contracts support the historical index and CLI.
The index also lets evaluations use only evidence available at the time of each event.
Verified ASN relationships give reviewers a starting point for investigating new providers.

## Evidence model

The hosting inventory keeps four kinds of evidence separate:

1. **provider inventory** — crypto-friendly and/or privacy-focused hosting kept for
   context and hunting. Cryptocurrency payment support alone can qualify a provider
   for inventory inclusion, but it is **never** grounds for a malicious / high-risk
   detection verdict.
2. **ASN relationship** — which ASN a provider owns or uses (linking/context, not a
   detection unit). Reselling another operator's cloud does not transfer ASN ownership.
3. **CIDR location context** — the geolocation country (GeoLite2) of the IP ranges our
   tracked ASNs operate. A geolocation country is not proof of physical server location;
   it is hunting context.
4. **incident / high-risk detection** — exact IOC IPs and generalized CIDRs that
   cleared a conservative promotion policy.

## Repository Model

Source of truth:

- `data/providers.yml`
- `data/asns.yml`
- `data/cidrs.yml`
- `data/incidents/*.yml`

Collected observations (refreshed by a scheduled workflow, not hand-edited):

- `data/relay/globalping-egress.csv`
- `data/relay/checkhost-egress.csv`

Generated outputs:

- `generated/detection/provider-ranges.csv`
- `generated/detection/high-risk-cidrs.csv`
- `generated/detection/incident-iocs.csv`
- `generated/context/kr-localized-cidrs.csv`
- [Privacy and shared egress artifacts](#privacy-and-shared-egress) in `generated/context/`
- `generated/legacy/providers-bridge.csv`
- `data/vps-providers.csv`
- `data/ip-ranges/known-providers.csv`

The `*.yml` files are stored as JSON-compatible YAML so the scripts can parse them without external dependencies.

## Detection Outputs

Primary detection inputs:

- `generated/detection/incident-iocs.csv`
  - exact IPs from public reports or documented first-party observations
  - review the incident date and evidence before using an IP in an alert or enforcement rule
- `generated/detection/high-risk-cidrs.csv`
  - generalized CIDRs that cleared the repo's conservative policy
  - intended for broader detection once range-level evidence exists

Context / hunting input:

- `generated/detection/provider-ranges.csv`
  - provider inventory ranges derived from linked ASNs
  - useful for hunting and enrichment
  - not a malicious-infrastructure verdict by itself

## Downstream Data Contract

For a reproducible analysis, resolve `main` to a commit SHA once. Fetch all related files from
that revision and record the SHA with your results. The following paths form the public interface:

- **Consumed artifacts:** `generated/detection/provider-ranges.csv`,
  `generated/detection/high-risk-cidrs.csv`, `generated/detection/incident-iocs.csv`,
  `data/relay/globalping-egress.csv`, `data/relay/checkhost-egress.csv`,
  `queries/manual/relay-ua-signatures.csv`, `generated/context/privacy-egress.csv`
  (+ `…-kr.csv`, `privacy-membership-v1.csv.gz`, `privacy-manifest-v1.json`,
  `privacy-status-v1.json` — see [docs/contracts/privacy-egress-v1.md](docs/contracts/privacy-egress-v1.md)).
- **Stability:** columns are **append-only** (new columns are added at the end; existing column
  names and meanings do not change). Breaking changes are announced before they land. Parse by
  **header name**, not column position, with an RFC 4180 CSV reader — several fields (`org`,
  `network`) contain quoted commas. `high-risk-cidrs.csv` can be header-only (0 rows); handle an
  empty body gracefully.
- **Refresh cadence (UTC):** detection CSVs weekly (Mon 00:17, `update-asn.yml`; provider
  discovery feeds in Wed 02:15, `discover-providers.yml`); `globalping-egress.csv` every 2 hours
  (`globalping-egress.yml`); `checkhost-egress.csv` daily (03:23, `checkhost-egress.yml`);
  `privacy-egress.csv` daily (04:47, `privacy-egress.yml`);
  `relay-ua-signatures.csv` is maintained by hand.
- **Scope.** General cloud hosting inventories are outside this project's scope. Cloudflare
  ranges and AS13335 announcements are included specifically for privacy and network context.
  The [residential proxy service](services/resi-proxy/) keeps its Layer3 feed and API key outside Git.
- **Meaning of a match, for actor classification:**
  - `provider-ranges.csv` → the egress IP is in an anonymous/crypto-friendly **hosting/VPS** range
    (datacenter egress). It is not a claim that the host is a VPN, nor a malicious verdict on its
    own. Filter to `status=provider_verified` for higher precision (`candidate` is lower-confidence).
  - `globalping-egress.csv` / `checkhost-egress.csv` → a probe used the address at the observation
    time. `network_type` describes the probe's connection. The requester may be elsewhere.
    Check-Host nodes use `datacenter` and leave `network` and `measurement_id` empty.
  - `relay-ua-signatures.csv` → a User-Agent pattern matched. Use the `confidence` column and
    corroborate generic patterns such as `libwww-perl` with additional request evidence.
  - `incident-iocs.csv` → an exact incident IP. Keep the evidence scoped to the recorded address.
  - `privacy-egress.csv` → see the range definitions below.

## Privacy and shared egress

The [daily workflow](.github/workflows/privacy-egress.yml) builds IPv4 and IPv6 ranges from
**A** (Cloudflare geofeed), **B** (Apple iCloud Private Relay), **C** (Cloudflare proxy ranges)
and **D** (AS13335 announcements from RIPEstat).

| Label | Address set | Interpretation |
|---|---|---|
| `APPLE_PRIVATE_RELAY` | B − (A ∪ C) | Apple lists this range outside the two Cloudflare lists |
| `CF_APPLE_RELAY` | B ∩ (A ∪ C) | Apple and at least one Cloudflare list cover the address |
| `CF_GEOFEED_RESIDUAL` | A − B | Cloudflare geofeed coverage outside Apple's list |
| `CF_RESIDUAL` | C − B | Cloudflare proxy coverage outside Apple's list, including CDN infrastructure |

Keep **all** matching labels. An IP in both A and C but outside B has both residual labels.
Neither label confirms WARP or Workers use. Consumers such as ML-X combine this context with
their own request logs. See [classification limits](docs/relay/cloudflare.md).

The KR file includes rows tagged `country=KR`. Cloudflare proxy ranges have no country tag,
so use the global file for complete matching. AS13335 is available through membership only.

### Verify a snapshot

1. Fetch the [manifest](generated/context/privacy-manifest-v1.json), [status](generated/context/privacy-status-v1.json)
   and required artifacts from the same commit. Verify each artifact's SHA-256 against the manifest.
2. For [membership](generated/context/privacy-membership-v1.csv.gz), also compare the SHA-256 of the
   decompressed CSV with `dataset_version`. Preserve overlapping sources when building a local index.
3. Check that `manifest_sha256` in status matches the manifest. Assess freshness using the oldest
   source `last_success_at_utc`. If status is unavailable or invalid, use the manifest's source
   fetch times. A successful check can leave the dataset unchanged.

The [v1 contract](docs/contracts/privacy-egress-v1.md) defines the schemas and compatibility rules.

## Location Context

- `generated/context/kr-localized-cidrs.csv`
  - **DB-driven, not hand-picked.** `generate_location_context.py` takes the IP ranges of
    the ASNs we already track (owned/used by tracked providers) and intersects them with the
    GeoLite2 **country** database from `sapics/ip-location-db`. Every range that geolocates
    to Korea (KR) is emitted objectively — no sampling, no manual selection.
  - fields: `cidr, provider_id, vendor, asn, geo_country, source`
  - a geolocation country is **non-authoritative** and can change over time; it is not proof
    of physical server location and never a verdict. (Different geolocation providers can
    disagree; GeoLite2 is one source.)
  - **detection-exclusion rule:** location-context rows are hunting/enrichment only. They are
    deliberately kept out of `high-risk-cidrs.csv`, the incident IOC set, and every Sigma /
    Logpresso detection rule. Geolocating to KR never promotes a block to high-risk detection.

## Relay Egress Context (Globalping, Check-Host, relay User-Agents)

Public relay networks let anyone send traffic from someone else's IP. This sits beside the four
evidence layers as a separate **relay-egress context** set, in three forms:

- **Node services with enumerable egress IPs:**
  - `data/relay/globalping-egress.csv` — Globalping (jsDelivr) probe egress IPs. Globalping sends
    GET / HEAD / OPTIONS from ~5,700 volunteer-hosted probes, many on home lines, and the probe list
    hides IPs, so `scripts/collect_globalping_egress.py` observes them by measurement. Schema
    `ip, asn, network, country, city, network_type, adopted_by, observed_at, measurement_id, source`;
    refreshed every 2 hours by `.github/workflows/globalping-egress.yml` (rolling, one rate-limit
    window per run; rows older than 7 days re-measured, unseen for 30 days dropped).
  - `data/relay/checkhost-egress.csv` — Check-Host (`check-host.net`) node egress IPs. Check-Host
    publishes each node's IP in its directory, so `scripts/collect_checkhost_egress.py` just reads
    `https://check-host.net/nodes/hosts` (no measurement). Same schema as above (`network` and
    `measurement_id` empty, `network_type` `datacenter`, `adopted_by` holds the node hostname);
    refreshed daily by `.github/workflows/checkhost-egress.yml` (unchanged nodes keep their
    `observed_at`, nodes unseen for 30 days dropped).
- **Patchers identified only by User-Agent (no IP list):**
  - `queries/manual/relay-ua-signatures.csv` (`ua_pattern, service, notes, confidence`) —
    hand-maintained signatures for public server-side URL fetchers (Globalping, W3C Validator,
    SEOCheckBot, …). Benign link-preview / headless-render crawlers are deliberately excluded to
    avoid false positives; weigh the `confidence` column.
  - `queries/manual/sigma/globalping-probe-useragent.yml` and
    `queries/manual/logpresso/globalping-probe-useragent.logpresso` — rules on the fixed probe
    User-Agent `globalping probe (...)`.
- **The relay host is not the requester.** Relay-egress IPs are never IOCs: they stay out of
  `high-risk-cidrs.csv`, the incident IOC set, and every generated Sigma / Logpresso rule.
  Residential IPs are dynamic; trust a row only near its `observed_at`.

Details and source-code evidence: [docs/relay/globalping.md](docs/relay/globalping.md).

## Status Model

Providers:

- `provider_verified`
- `candidate`
- `rejected`

ASNs:

- `candidate`
- `abuse_candidate`
- `rejected`

CIDRs:

- `candidate`
- `abuse_candidate`
- `campaign_observed`
- `rejected`

Incident IOCs:

- `ioc_only`
- `campaign_observed`

## Conservative Promotion Rules

- A single IOC remains `/32`
- A single report does not justify `/24` promotion
- `provider inventory` and `high-risk CIDR` are separate outputs
- ASN is used for context and linking, not as the default detection unit
- Automatic provider discovery results (`generated/candidates/`) are not auto-merged into
  source data; a person reviews them first
- Relay-egress observations are refreshed automatically because they are context only and
  never feed a detection output

## Queries

Broad hunting queries:

- `queries/logpresso/all-vendors.logpresso`
- `queries/logpresso/all-vendors-vpn.logpresso`
- `queries/sigma/all-vendors.yml`

Conservative detection queries:

- `queries/logpresso/all-detection.logpresso`
- `queries/logpresso/all-detection-vpn.logpresso`
- `queries/logpresso/incident-iocs.logpresso`
- `queries/sigma/all-detection.yml`
- `queries/sigma/incident-iocs.yml`

Per-provider Logpresso and Sigma files are still generated from `provider-ranges.csv` for hunting workflows.

Hand-maintained rules (not generated, not IP-based):

- `queries/manual/sigma/globalping-probe-useragent.yml`
- `queries/manual/logpresso/globalping-probe-useragent.logpresso`

These rules match the Globalping probe User-Agent in web or WAF logs. Corroborate the match
with a [measurement ID](docs/relay/globalping.md) when available.

## Data Sources

The [ASN and country databases](https://github.com/sapics/ip-location-db) supply IPv4 ranges.
`validate_data.py` compares organization names with the ASN records. The location generator
intersects tracked ranges with GeoLite2 country data to produce the KR subset.

| Input | Collection method | Evidence retained |
|---|---|---|
| Hosting providers | Human review of incident reports, provider sites and discovery candidates | [Provider records](data/providers.yml) and [ASN links](data/asns.yml) |
| Globalping | Observe the source IP returned by an HTTP measurement from a probe | [Exit IP and observation time](data/relay/globalping-egress.csv) |
| Check-Host | Read the published node directory | [Node addresses](data/relay/checkhost-egress.csv) |
| Cloudflare, Apple and RIPEstat | Compare published IPv4 and IPv6 ranges | [Source membership, labels and freshness](docs/contracts/privacy-egress-v1.md) |
| Residential proxies | Use the daily Layer3 feed or frequent-exit Bloom filter | [Local lookup service](services/resi-proxy/) |

Globalping measurements rotate through probe groups. Groups become eligible for a new
measurement after seven days. Rows expire after 30 days without an observation.

## Pipeline

The [hosting pipeline](scripts/pipeline.py) generates two sets of rules. Use the provider
rules to explore a network and the incident rules to investigate documented activity.
Location data stays in a separate file.

```mermaid
flowchart TD
    A["Discovered candidates"] --> B{"Human review"}
    B -->|Accepted| C["Provider and ASN records"]
    C --> V["Validate inputs and ASN links"]
    I["Incident and CIDR evidence"] --> V
    N["ASN and country databases"] --> V
    V --> P["Provider ranges"]
    V --> D["Incident IPs and high-risk CIDRs"]
    V --> K["KR location context"]
    P --> H["Hunting queries and Sigma rules"]
    D --> R["Detection queries and Sigma rules"]

    classDef hunt fill:#eef2ff,stroke:#6366b0,color:#20264f
    classDef detect fill:#fff1d6,stroke:#b17c22,color:#633b08
    classDef context fill:#e5f6f1,stroke:#258475,color:#104b43
    class P,H hunt
    class D,R detect
    class K context
```

The [Logpresso generator](scripts/generate_queries.py) and [Sigma generator](scripts/generate_sigma.py)
keep these paths separate. An `all-vendors` match identifies a network worth investigating.
`all-detection` uses exact incident IPs and ranges that passed the [promotion policy](#conservative-promotion-rules).

### Run locally

```bash
# Full pipeline
python3 scripts/pipeline.py

# Skip ASN download
python3 scripts/pipeline.py --skip-fetch

# Single provider query/rule regeneration
python3 scripts/pipeline.py --skip-fetch --vendor BitLaunch

# Validate source data only
python3 scripts/validate_data.py
```

Scheduled workflows (`.github/workflows/`):

| Workflow | Schedule | Does |
|---|---|---|
| `update-asn.yml` | weekly, Mon 00:17 UTC | fetch sapics DBs, run `pipeline.py --skip-fetch`, commit generated data |
| `discover-providers.yml` | weekly, Wed 02:15 UTC | collect provider candidates into `generated/candidates/` (reviewed by a person) |
| `globalping-egress.yml` | every 2 hours | rolling refresh of `data/relay/globalping-egress.csv` |
| `checkhost-egress.yml` | daily, 03:23 UTC | snapshot of `data/relay/checkhost-egress.csv` from the Check-Host node directory |
| [privacy-egress.yml](.github/workflows/privacy-egress.yml) | daily, 04:47 UTC | Check Cloudflare, Apple and RIPEstat sources, publish status and refresh changed classifications, membership and manifest |

The relay-egress collectors are separate from `pipeline.py`:

```bash
python3 scripts/collect_checkhost_egress.py --dry-run         # show the Check-Host node snapshot
python3 scripts/collect_globalping_egress.py --dry-run        # show due groups
python3 scripts/collect_globalping_egress.py --country KR     # refresh KR probes now
```

Pipeline stages:

1. `fetch_asn.py` — fetch ASN and country databases
2. `validate_data.py` — validate records and cross-check ASN organizations
3. `generate_legacy_bridge.py`
4. `generate_provider_ranges.py`
5. `generate_incident_iocs.py`
6. `generate_high_risk_cidrs.py`
7. `generate_location_context.py` — KR location-context CSV (isolated from detection)
8. `generate_queries.py`
9. `generate_sigma.py`

## Current Seed Examples

- `GhostVPS`
  - provider record only
  - official site confirms VPS service and crypto payments
- `AS48090`
  - tracked as ASN context with abuse-related public telemetry
- `83.142.209.0/24`
  - retained as `candidate`, not promoted into `high-risk-cidrs.csv`
- `83.142.209.11`, `45.148.10.212`, `142.11.206.73`
  - retained as incident IOC `/32` entries

## Policy

- [policy.md](docs/policy.md)
- [review-checklist.md](docs/review-checklist.md)

## Disclaimer

This repository is for defensive security research, detection engineering, and threat hunting. It must not be used to justify blanket blocking of an entire provider without validating operational impact and additional context.
