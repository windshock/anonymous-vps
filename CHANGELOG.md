# Changelog

All notable changes to the Anonymous VPS Intelligence dataset and tooling.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased] — 2026-12-29

### Added
- **Wider residential index + frequency bands.** Alongside the always-on `alwayson.exact`
  (`percent_days_seen >= 83`), the producer now publishes `residential.exact` — the same
  L3EXACT1 format with a lower floor (`>= 17`, ~27.1 M IP, ~78 MB compressed), built from the
  **same feed snapshot and `source_sha256`**. `proxy_check.py --residential` uses it, and every
  MATCH now reports a `frequency_band`: `always-on` (≥83%), `frequent` (50–82%), `occasional`
  (17–49%), `rare` (<17%) — context, not severity. The help/output also make explicit that a
  `NO` means "absent from **this** index", not "not a proxy" (the default always-on index omits
  the lower bands). The always-on index, the Bloom, and the ML-X contract are unchanged;
  `exact_build.build_exact(..., min_pct=)` and `refresh.py --residential-only` drive the second
  build, isolated so it can never fail the bloom or the always-on exact.

## [Unreleased] — 2026-12-16

### Added
- **Exact IPv4 index (L3EXACT1) with observation metadata.** The residential-proxy "always-on
  exit" membership moves from the Bloom filter to an exact, lossless `/16`-prefix index
  (`scripts/exact_index.py`, ~12.3 MB compressed) carrying per-IP `percent_days_seen` and
  last-seen age. `scripts/proxy_check.py` now defaults to it (MATCH/NO + metadata), with the
  legacy Bloom kept via `--bloom`. The producer (`services/resi-proxy/app/exact_build.py`)
  publishes both from the same feed snapshot (same `source_sha256`); the ML-X consumer cut over
  after an exhaustive same-snapshot match (0 miss/extra/mismatch). Contract:
  `docs/intel/exact-index-contract.md`; evaluation: `docs/intel/exact-ipv4-index-eval.md`.
- **Providers:** AkileCloud (AS61112) and PoloCloud (AS151338) — no-KYC/USDT budget VPS.

- **Relay egress context: Globalping.** Globalping lets anyone send GET / HEAD / OPTIONS
  requests from volunteer-hosted probes, many on residential lines, so requesters can borrow
  those IPs as egress. New `scripts/collect_globalping_egress.py` observes each probe's egress
  IP through `https://1.1.1.1/cdn-cgi/trace` into `data/relay/globalping-egress.csv`
  (first run: 39 of 40 KR probes, 2026-12-16). Context only; kept out of every detection output.
- `.github/workflows/globalping-egress.yml`: rolling refresh every 2 hours (one rate-limit
  window per run). Due groups (missing or older than 7 days) are measured residential-first;
  fresh results replace their group's rows, rows unseen for 30 days are dropped.
- Hand-maintained User-Agent rules in `queries/manual/` (Sigma + Logpresso) for
  `globalping probe (...)`.
- `docs/relay/globalping.md`: how the network works, HTTP limits, the 7-day result retention,
  a known abuse-report case, and the planned HTTP misuse controls (jsdelivr/globalping#957).

## [Unreleased] — 2026-08-26

### Fixed
- **CI: dead ASN source URL (HTTP 404).** The *Weekly Detection Data Refresh*
  workflow had failed every run since 2026-06-22. Root cause: `sapics/ip-location-db`
  restructured its repository, replacing the single `asn/` directory with
  per-source directories (`dbip-asn`, `geolite2-asn`, `iptoasn-asn`, `origin-asn`),
  so the hard-coded `asn/asn-ipv4.csv` path returned 404 in `fetch_asn.py`.
  Switched the source to `geolite2-asn/geolite2-asn-ipv4.csv`.
  - The GeoLite2 file matches the previous format byte-for-byte
    (`start,end,asn,"org name"`) — in fact the old `asn/asn-ipv4.csv` **was** the
    GeoLite2 dataset.
  - It keeps the **org-name column populated**, which `validate_data.py`'s ASN
    ownership check depends on. `dbip-asn-ipv4.csv` was rejected because its
    org-name column is empty.

### Added
- **Inventory expansion: 6 evidence-backed providers (all `candidate`).** 1984 Hosting
  (AS44925), IncogNET (AS40663), NiceVPS (AS49447), and AlexHost (AS200019/AS207636)
  are linked to their own ASNs (verified against the sapics DB), so they feed
  provider-ranges and the KR location-context extraction automatically; OrangeWebsite
  (runs inside Advania AS50613, not its own ASN) and SporeStack (reseller) are provider
  records only. Each carries official-site + payment evidence. Discovered via research,
  not auto-scraped. Affiliate/SEO-only "no-KYC VPS" listing sites were deliberately excluded.
- **DB-driven KR location-context artifact.** New `generate_location_context.py`
  intersects the IP ranges of tracked ASNs (owned/used by tracked providers) with the
  GeoLite2 **country** database from `sapics/ip-location-db` and emits every
  KR-geolocated range to `generated/context/kr-localized-cidrs.csv` (columns
  `cidr, provider_id, vendor, asn, geo_country, source`). No hand-picking or sampling —
  the 2026-08 snapshot yields 12 CIDRs (Datacamp AS212238 ×9, EstNOC AS206804 ×2,
  M247 AS9009 ×1). `fetch_asn.py` now also downloads `data/country-ipv4.csv`.
  **Isolation guarantee:** these rows are deliberately kept out of the high-risk CSV,
  incident IOCs, and every Sigma / Logpresso rule. A geolocation country is not proof
  of physical server location, and geolocating to KR never promotes a block to detection.
- **Verified providers: `coin-host` and `evoxt`.** Both added as `provider_verified`
  (official crypto-payment evidence; `evoxt` also advertises a Seoul/KINX region),
  each with **no** ASN record because ownership is not evidenced.
- **Payment evidence enriched** for Njalla, Shinjiru, Black.host, VSYS, Impreza.host,
  and Cherry Servers using official pages; Seoul-offering evidence added to BitLaunch
  and GhostVPS without any provider-wide country tag.
- **Providers / ASNs: M247 (AS9009) and EstNOC (AS206804).** Both operate their
  own ASN (registered `owned_by_provider`, `abuse_candidate`). Added to close a
  coverage gap for **country-localized anonymous hosting/VPN allocations** —
  foreign providers that register/geolocate blocks inside a target country to
  evade geo-IP blocking.
  - Evidence is **public only**: official sites + RIPE RDAP registry records.
  - Notable public signal: some M247 and EstNOC `/24`s carry a RIPE
    `LEGAL CONCERNS` remark (e.g. `M247-SOUTH-KOREA`, `EstNOC-Korea`).
  - See `reports/kr-localized-anonymous-vps-2026-08.md`.

### Changed
- **Provider identity corrected.** `datacamp-limited` is now modeled as the UK
  hosting/CDN operator that owns AS212238 (`datacamp.co.uk`, service type `hosting`,
  no payment methods, relationship `owned_by_provider`). It was previously
  mis-modeled with the crypto-payment brand's domain and service. That crypto-payment
  brand is now a **separate** `coin-host` provider record (operator Solar
  Communications GmbH) with no ASN attributed. AS212238 links **only** to
  `datacamp-limited`, which remains foreign-operated KR/Seoul hosting inventory.
- **Validator modularized + offline test harness.** `validate_data.py` is now a thin
  CLI over `validation_common.py`, `validate_asn.py`, and `validate_records.py`, which
  enforce controlled `service_types` / `payment_methods` vocabularies and the new
  `location_context` schema. A dev-only `pytest` suite (`tests/`, `uv` dev group)
  locks current behavior and the new contracts; runtime scripts stay
  standard-library-only. The pipeline `--dry-run` now correctly writes no files.
- **ASN data source migrated** from `asn/asn-ipv4.csv` → `geolite2-asn/geolite2-asn-ipv4.csv`
  (see Fixed). `data/asn-meta.json` `source` field updated accordingly.
- **Refreshed ASN data to 2026-08-25** (403,434 rows) and regenerated all outputs.
  `provider-ranges.csv` grew from ~3.1k to ~6.7k rows, mostly from M247's large
  allocation footprint.

### Data-quality note
- The earlier local fix removing misattributed ASNs (`AS20473` The Constant
  Company/Vultr, `AS396998` Path Network) and adding the sapics ownership check
  in `validate_data.py` was preserved on top of the refreshed upstream data.
  `validate_data.py` passes with only brand-vs-legal-name warnings.

> **Caution:** M247 is a large backbone used by many commercial VPNs; its ranges
> carry legitimate traffic. `provider-ranges` is a **hunting/context** input, not
> a blanket blocklist. Validate operational impact before range-level blocking.
