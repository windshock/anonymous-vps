# Anonymous VPS Intelligence

A curated defensive repository for tracking infrastructure attackers use as a source address:
anonymous or crypto-friendly VPS / hosting that appears in public incident reporting, public relay
networks that let anyone send traffic from someone else's IP, and residential-proxy exits.

> **What's new (2026-12)**
> - New **relay-egress context**: public relay networks let anyone send traffic from someone
>   else's IP. `data/relay/globalping-egress.csv` (Globalping, every 2 h) and
>   `data/relay/checkhost-egress.csv` (Check-Host, daily) record observed node egress IPs, and
>   `queries/manual/relay-ua-signatures.csv` lists server-side URL-fetcher User-Agents. Context
>   only — the relay host is not the requester, so these never enter detection outputs.
> - New **residential-proxy exit context**: the internal `services/resi-proxy/` service serves
>   in-memory IP lookups for the Layer3 Intel residential-proxy feed (context only, never a block
>   list). Its 1.69 GB daily feed and API key never enter git — only the service code does.
> - A **downstream data contract** pins the consumed artifacts (schemas, cadence, scope) for other
>   projects that pull from `main`.
>
> **2026-08**
> - Data model now keeps **four separate evidence layers** (provider inventory · ASN relationship · CIDR location context · incident/high-risk detection) — crypto payment alone qualifies a provider for inventory, never for detection.
> - New **CIDR location-context** layer + isolated artifact `generated/context/kr-localized-cidrs.csv`, **DB-driven**: tracked-ASN ranges are intersected with the GeoLite2 country DB to extract KR-geolocated ranges objectively (no hand-picking). Deliberately kept out of every detection output.
> - Provider identity corrected: **Datacamp Limited** (`datacamp.co.uk`, owns AS212238) is separated from the crypto-payment `coin-host` provider record; verified `coin-host` and `evoxt` added with no ASN.
> - Tooling: validator split into focused modules + an offline `pytest` harness (dev-only; runtime stays dependency-free); pipeline `--dry-run` now writes nothing.
>
> Full details in [CHANGELOG.md](CHANGELOG.md).

The repository is intentionally detection-first:

- `provider inventory` is kept for context and hunting
- `incident IOC` stays at `/32` when evidence is narrow
- `high-risk CIDR` is only promoted when range-level generalization is justified

This repository does not label all VPS providers as malicious. It keeps **four
separate evidence layers** so that one fact never silently implies another, plus separate context
sets for relay egress (Globalping, Check-Host, relay UAs — see
[Relay Egress Context](#relay-egress-context-globalping-check-host-relay-user-agents)),
residential-proxy exits (the internal [`services/resi-proxy/`](services/resi-proxy/) service), and
privacy / shared egress (Cloudflare + Apple iCloud Private Relay — see
[docs/relay/cloudflare.md](docs/relay/cloudflare.md)):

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
- `generated/legacy/providers-bridge.csv`
- `data/vps-providers.csv`
- `data/ip-ranges/known-providers.csv`

The `*.yml` files are stored as JSON-compatible YAML so the scripts can parse them without external dependencies.

## Detection Outputs

Primary detection inputs:

- `generated/detection/incident-iocs.csv`
  - exact IPs from public incident reporting
  - safest starting point for blocking or high-confidence alerting
- `generated/detection/high-risk-cidrs.csv`
  - generalized CIDRs that cleared the repo's conservative policy
  - intended for broader detection once range-level evidence exists

Context / hunting input:

- `generated/detection/provider-ranges.csv`
  - provider inventory ranges derived from linked ASNs
  - useful for hunting and enrichment
  - not a malicious-infrastructure verdict by itself

## Downstream Data Contract

Other projects consume these artifacts directly from GitHub `main` (raw). The following is a
stable interface — treat it as an API:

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
  `relay-ua-signatures.csv` is hand-maintained (changes on commit, no schedule). All committed to
  `main` by Actions.
- **Scope boundary (charter).** The committed data here is **anonymous / crypto-friendly VPS
  ranges** and the **public relay-egress** sets (Globalping, Check-Host, and relay User-Agent
  signatures). Mainstream-cloud public ranges (AWS, Oracle, Alibaba, GCP, Azure, Cloudflare) are
  out of scope. The **residential-proxy exit** context is provided by the internal
  `services/resi-proxy/` service (Layer3 feed): its 1.69 GB daily feed and API key are **never
  committed** — loaded in-memory on the cluster — so no bulk/paid data lands in this public repo.
  Like relay-egress, residential-proxy is **context only, never a block list**.
- **Meaning of a match, for actor classification:**
  - `provider-ranges.csv` → the egress IP is in an anonymous/crypto-friendly **hosting/VPS** range
    (datacenter egress). It is not a claim that the host is a VPN, nor a malicious verdict on its
    own. Filter to `status=provider_verified` for higher precision (`candidate` is lower-confidence).
  - `globalping-egress.csv` / `checkhost-egress.csv` → the IP is a **relay/measurement egress**, not
    the requester. `network_type` (`eyeball`/`datacenter`) describes the relay host's link, **not**
    the actor — an `eyeball` match must not be read as "the requester is on a home line." Context
    only; never block on it. (Check-Host nodes are server-hosted, so their `network_type` is
    `datacenter`, and `network`/`measurement_id` are empty.)
  - `relay-ua-signatures.csv` → the request arrived through a public server-side URL fetcher
    identified by its User-Agent (`ua_pattern`, `service`, `notes`, `confidence`). Use with the
    `confidence` column; `low` entries (e.g. generic `libwww-perl`) need corroboration. Benign
    link-preview / headless-render crawlers (e.g. `facebookexternalhit`, `HeadlessChrome`) are
    deliberately **excluded** to avoid false positives.
  - `incident-iocs.csv` → an exact `/32` from public incident reporting; keep it at `/32` and do not
    generalize to its CIDR.
  - `privacy-egress.csv` → the IP is a **shared / privacy egress** (`APPLE_PRIVATE_RELAY`,
    `CF_APPLE_RELAY`, `CF_RESIDUAL`, or `CF_GEOFEED_RESIDUAL`), not the requester — context only,
    never block. `CF_GEOFEED_RESIDUAL` (`CF geofeed − Apple`) is an analysis candidate, **not**
    WARP; see [docs/relay/cloudflare.md](docs/relay/cloudflare.md).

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
| `privacy-egress.yml` | daily, 04:47 UTC | refresh `generated/context/privacy-egress.csv` (+ KR) from the Cloudflare geofeed and Apple Private Relay lists |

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
