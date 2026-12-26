# Anonymous VPS Intelligence

Identify the infrastructure behind a source IP in an access log. This project tracks
anonymous and crypto-friendly hosting, public measurement relays, residential proxy exits,
and privacy services. It publishes versioned data for security teams and log analysis tools.

**An IP match describes infrastructure.** A single address can serve many users. Check the
observation time and request behavior before attributing activity or taking action.

## Choose a dataset

| Question | Start here | What a match tells you |
|---|---|---|
| Has this exact IP appeared in an incident? | [Incident IOCs](generated/detection/incident-iocs.csv) | Evidence for the listed IP and incident |
| Is there evidence for a wider range? | [High-risk CIDRs](generated/detection/high-risk-cidrs.csv) | The range passed the [promotion policy](#conservative-promotion-rules) |
| Is the IP in a tracked hosting network? | [Provider ranges](generated/detection/provider-ranges.csv) | A provider and ASN association for investigation |
| Could a public probe have sent the request? | [Globalping](data/relay/globalping-egress.csv) · [Check-Host](data/relay/checkhost-egress.csv) | An observed probe exit at a recorded time |
| Does the IP fall in Apple or Cloudflare ranges? | [Global CSV](generated/context/privacy-egress.csv) · [KR subset](generated/context/privacy-egress-kr.csv) | One or more range labels, explained [below](#privacy-and-shared-egress) |
| Which source lists contain the IP? | [IPv4 and IPv6 membership](generated/context/privacy-membership-v1.csv.gz) | Independent membership in four source lists, including AS13335 |
| Has a residential proxy feed observed the IP? | [Residential proxy service](services/resi-proxy/) | A lookup against a separately provisioned feed. The repository contains the service code only. |

For automated ingestion, start with the [downstream data contract](#downstream-data-contract).
See the [changelog](CHANGELOG.md) for release history.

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

These match the fixed Globalping probe User-Agent in web/WAF logs. A match means the request was
relayed through Globalping; the requester is unknown and the source IP is not an IOC.

## Data Sources

### ASN IP 대역 — sapics/ip-location-db

- Repository: https://github.com/sapics/ip-location-db
- File: `data/asn-ipv4.csv` (자동 다운로드)
- Format: `ip_range_start, ip_range_end, asn_number, org_name`
- Update: 매주 자동 갱신 (GitHub Actions)
- Origin: RouteViews + DB-IP + 5개 RIR (ARIN/RIPE/APNIC/LACNIC/AFRINIC)

ASN → IP 대역 변환과 **ASN 소유자 검증**에 사용됩니다.
`validate_data.py`가 `asns.yml` 등록 시 sapics 대조를 통해 오귀속을 자동 차단합니다.

### 국가 IP 대역 — sapics/ip-location-db (GeoLite2)

- File: `data/country-ipv4.csv` (자동 다운로드, `fetch_asn.py`)
- Format: `ip_range_start, ip_range_end, country_code`

`generate_location_context.py`가 추적 ASN 대역과 이 국가 DB를 교차하여
KR로 지오로케이션되는 대역을 자동 추출합니다(수작업 선별 없음).

### Globalping 프로브 출발지 — 측정으로 수집

- API: https://api.globalping.io/v1 (`GET /probes`, `POST /measurements`)
- File: `data/relay/globalping-egress.csv`
- 방법: 프로브 목록에는 IP가 없으므로, 각 프로브에서 `https://1.1.1.1/cdn-cgi/trace`로 HTTP 측정을 보내
  응답의 `ip=` 값을 기록합니다.
- Update: 2시간마다 (`globalping-egress.yml`). 익명 한도는 IP당 시간당 250 프로브라 실행 한 번에 한도 한 번
  분량만 씁니다. 7일 지난 그룹을 다시 측정하고, 30일간 관측되지 않은 행은 지웁니다.

### 공급자 목록 — 수동 연구

`data/providers.yml`의 공급자 목록은 외부 자동 수집 소스가 없습니다.
위협 인텔리전스 보고서, LLM 보조 검색, 사고 분석을 통해 사람이 직접 추가합니다.

## Pipeline

```
[사람/LLM 연구]        [sapics/ip-location-db]
providers.yml    +      asn-ipv4.csv (매주 갱신)
asns.yml
cidrs.yml
incidents/*.yml
        │                    │
        └────────┬───────────┘
                 ▼
         validate_data.py
         (형식 검증 + sapics ASN 오귀속 검출)
                 │
    ┌────────────┼──────────────────────┐
    ▼            ▼                      ▼
vps-providers  known-providers.csv  generated/detection/
.csv                                provider-ranges.csv
                                    high-risk-cidrs.csv
                                    incident-iocs.csv
                                         │
                                queries/logpresso/
                                queries/sigma/
```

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

1. `fetch_asn.py` — sapics에서 최신 ASN IP 대역 다운로드
2. `validate_data.py` — 형식 검증 + sapics ASN 소유자 대조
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
