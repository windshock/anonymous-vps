# Exact Index rollout — state log

Tracks the Bloom → Exact IPv4 Index cutover (owner-approved 2026-12-28, E = exact +
metadata). anonymous-vps = coordinator; ML-X = consumer. Each transition records the
commit / data version / verification / owner. Production (Bloom, CronJob, Drive, ML-X
contract) stays intact until all §6.3 conditions pass; INTEGRATION_COMPLETE only after a
real ops cutover + post-validation.

## State

`OWNER_APPROVED → CONTRACT_PROPOSED → CONTRACT_ACCEPTED → PRODUCER_READY →
CONSUMER_READY → DUAL_PUBLISH_READY → SHADOW_VALIDATION → EXACT_PRIMARY →
PRODUCTION_VERIFIED → INTEGRATION_COMPLETE` (fail → FIX_AND_RETEST).

| date (UTC) | state | commit / artifact | result | who |
|---|---|---|---|---|
| 2026-12-28 | OWNER_APPROVED | — | E adopted; scope approved | owner |
| 2026-12-28 | CONTRACT_PROPOSED | branch `experiment/exact-ipv4-index` | contract v1 sent to ML-X | anonymous-vps |
| 2026-12-28 | CONTRACT_ACCEPTED | `docs/intel/exact-index-contract.md` | ML-X accepted w/ conditions (reserved=0, same source_sha256, 36/72h STALE, config names, shadow jsonl) | ML-X |
| 2026-12-28 | (producer R1–R6) | `6e36f7d` | R1 strict IPv4, R2 load-time integrity+structural, R4 aging, R6 builder checks — 115 tests pass | anonymous-vps |
| 2026-12-28 | (sample) | `index_sha256 314c9b6b…` | sample `alwayson.exact`(+gz+feed.json) on mlxwork `/work/intel/resi-proxy/sample/` for Reader dev | anonymous-vps |
| 2026-12-28 | CONSUMER_READY | ML-X `mlx/exitset.py @ e2c9e59` (330 tests) | exhaustive: Bloom ⊇ Exact (NO/MATCH=0), Bloom FP 1.015% measured; reader activation 0.21s | ML-X |
| 2026-12-28 | (producer §4) | `ae2785a` | dual-publish in refresh.py (exact alongside bloom, same source_sha256, isolated); 117 tests | anonymous-vps |
| 2026-12-28 | DUAL_PUBLISH_READY | `index_sha256 052458c5…`, `source_sha256 31c8495c…` | prod `alwayson.exact`(+gz+feed.json) on mlxwork; bloom+exact feed.json paired; both verified | anonymous-vps |
| 2026-12-28 | SHADOW_VALIDATION | ML-X `632ea74` (INTEL_EXIT_MODE=shadow) | exact loads in alert pod (paired sha, STALE=normal), first record Bloom=Exact match; log `/work/prod/intel/exact-shadow.jsonl`; first check 2026-12-29 12:13 KST | ML-X |
| 2026-12-28 | PRODUCTION_VERIFIED | exhaustive Job `mlx-exact-verify-cb71234` (309s) | same_snapshot true (sha 31c8495c); GT 5,270,115 == Exact (0 missing/extra, 0 percent mismatch); reader samples 200k MATCH + 20k percent + 200k below-threshold NO + 200k out-of-feed NO all correct; live 18/18 consistent (0 NO/MATCH) | both |
| 2026-12-28 | EXACT_PRIMARY | ML-X `17fa576` (INTEL_EXIT_MODE=exact), ML-X owner approved | cutover 15:10 KST; via=exact confirmed in alert pod | ML-X |
| 2026-12-28 | INTEGRATION_COMPLETE | vendor-regenerated snapshot (`reference_at` 2026-12-26T09:04:22Z → 2026-12-27T10:04:30Z; `source_sha256` 36ee1c0e…; 5,263,039 entries, −7,076) | real refresh observed end-to-end: new source activated, STALE→FRESH, exhaustive re-run `same_snapshot` true, GT 5,263,039 == Exact (0 missing/extra, 0 percent mismatch), reader 200k×3 + 20k pct all correct; vendor-watch retired. 24h prior production also clean | both |

## Code review (§2) — must be done before production

| item | status | commit |
|---|---|---|
| R1 strict IPv4 validation | done | 6e36f7d |
| R2 integrity enforced at load | done | 6e36f7d |
| R3 unified format contract (v1 frozen) | done | (contract doc) |
| R4 last_seen aging to query time | done | 6e36f7d |
| R5 benchmark reproducibility (D/E/meta, P50/95/99, RSS, stage timings, env/seed) | done | 080724c+ |
| R6 builder validation + doc fix | done | 6e36f7d |

## Cutover conditions (§6.3)

- [x] R1,R2,R4,R6 ; [x] R5
- [x] format contract agreed (v1)
- [x] producer tests ; [x] consumer tests (ML-X 330)
- [x] exhaustive exact vs ground-truth (GT 5,270,115 == Exact, 0 miss/extra/pct-mismatch; reader 200k×3 + 20k pct correct) ; [x] metadata integrity
- [x] no Bloom-contract regression (bloom bytes unchanged; feed.json additive only)
- [x] dual-publish live (same source_sha256 31c8495c)
- [x] shadow validation — exhaustive pass + live 18/18 clean; ML-X owner approved early cutover (vendor had not regenerated, so a 24h wait could not add a refresh cycle)
- [x] 0 unexplained mismatches
- [x] within ops resource limits (256Mi consumer, 21 MB index) ; [x] real new-data refresh observed — vendor regenerated the 2026-12-27 snapshot (`reference_at` 2026-12-27T10:04:30Z); new-file activation + STALE→FRESH + exhaustive re-run all passed (GT 5,263,039 == Exact, 0 miss/extra/pct-mismatch)
- [x] rollback verified (fallback→Bloom/MAYBE or INTEL_EXIT_MODE=bloom)

## TODO (producer) — all complete 2026-12-28

~~R5 benchmark upgrade; §4 producer pipeline (refresh.py: build Bloom + exact from one
snapshot, same source_sha256, atomic publish, manifest-last, Drive mirror of
`alwayson.exact.gz`); §7 public CLI (`proxy_check.py` exact default + Bloom compat); §8 CI
(`proxy-check.yml` exact builder/reader, synthetic only); DUAL_PUBLISH_READY → coordinate
shadow with ML-X (scheduled, spans a daily cycle) → cutover → README/docs → final report.~~
Done; cutover verified across a full vendor refresh cycle (see state table). Bloom stays
dual-published as the reversible fallback (contract v1).
