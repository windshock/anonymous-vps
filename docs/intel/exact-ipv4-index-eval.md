# Exact IPv4 Index vs Bloom filter — feasibility study (residential-proxy set)

Independent re-evaluation of whether anonymous-vps should keep the `L3BLOOM1` Bloom
filter or switch to an exact IPv4 index for the Layer3 residential-proxy "always-on
exit" membership. Measured on the **real** feed. Research only — production (Bloom
build, CronJob, Drive mirror, ML-X contract) is unchanged; work is on branch
`experiment/exact-ipv4-index`.

## 1. Recommendation (owner decides; no production switch yet)

**Switch to an exact index, and prefer the metadata variant (option E).** The current
Bloom-1% is the only candidate that materially hurts analysis, and exact costs little:

- **Exactness matters here.** The negative base rate is tiny (0.5% of normal visitors
  are always-on exits), so a 1% structural false-positive **triples** the visitor hit
  rate and collapses the attacker-vs-visitor likelihood ratio from **92 to 31** (§7).
  Exact keeps it at 92.
- **Exact is not meaningfully bigger on the wire.** Sorted exact IPs compress well;
  Bloom bits do not. Exact membership ships in **9.6–10.0 MB gzip** vs Bloom-1%'s
  6.3 MB, and the full **metadata** index (exact + "observed N/30 days" + "last seen
  N days ago") is **12.3 MB gzip** — about 2× Bloom-1%, for a strictly more useful,
  exact artifact. It fits ML-X's 256 MiB consumer with room to spare.
- **Exact builds in ~60 ms** (sort + pack) vs ~15–24 s for Bloom (hash every IP × k),
  and turns a bare `MAYBE` into *"observed 29/30 days, last seen yesterday."*

Fallbacks if metadata is unwanted: **C** (plain sorted uint32, 9.6 MB gzip, smallest
exact wire size) or **E-membership** (`/16`+uint16, 10.8 MB RAM, smallest resident).
Keeping Bloom (A) is not recommended; if kept, drop FPR to ≤0.1% (§7).

## 2. Existing design & why it is worth revisiting

`services/resi-proxy/app/bloom.py` builds `L3BLOOM1` from rows with
`percent_days_seen >= 83`. Per ML-X (owner of the consumer), the Bloom was a
**near-default** choice, never size-compared to an exact set: the constraint was "don't
load the multi-GB feed into Logpresso/k8s," the used signal is one subset, and "a few
MB, stdlib-only, no false negatives" settled it. So the premise this study tests — that
an exact index is impractical — was never established.

Consumer facts that shape the compatibility plan (ML-X, `mlx/intel.py`): the reader is
**not** mmap — each alert process reads the whole file on mtime change, parses the
`<8sQIQI` header, caches it; a **magic mismatch is treated as "no file" (None) and the
tag silently disappears** (no error). Container memory limit is 256 MiB. The tag is a
**display/aux** signal (card line + an infra-class fallback), not used in scoring,
auto-block, or alert suppression.

## 3. Real-feed analysis (§5)

Source feed `residential_proxies.csv.gz`, sha256
`31c8495cb5005975f676c802bb461df8daa254cf608490fb7642a6402806743c`:

| metric | value |
|---|---|
| total rows / IPv4 / IPv6 / invalid | 80,052,746 / 80,052,746 / 0 / 0 |
| duplicate IPv4 (whole feed) | **0** (feed already deduplicated) |
| selected (`percent_days_seen >= 83`) unique | **5,270,115** |
| used /16 prefixes | 26,143 of 65,536 (mean 201.6, median 48, p95 808, p99 2,276, max 32,069) |
| ground-truth sorted-unique set sha256 | `2ae6559f396d412e85a21d6ea1819e15a8e254f04c5d0b536132804f8b171c24` |

`percent_days_seen` is quantized, so **`>= 83` is exactly `>= 25` feed-days**
({83,86,90,93,96,100} = {25,26,27,28,29,30} days). Caveat (ML-X): feed-days and the
Layer3 per-IP API `days_seen_30d` differ by −4…+5 for the same IP, so the two are close
but not identical sets. `last_seen` is a **real per-IP timestamp** spanning ~30 days
feed-wide (not the snapshot time); within the selected set it spans ~6.4 days, so a
per-IP "last seen N days ago" is derivable (89% = 0 days, remainder 1–6).

Ground truth is extracted independently of the candidate implementations (`analysis.py`:
plain parse → `numpy.unique`), so an implementation bug cannot propagate into the
baseline.

## 4. Size, correctness, build (§10.1) — real selected set (5,270,115 IPs)

| method | raw bytes | **gzip (deploy)** | build | exact? | measured FP |
|---|---:|---:|---:|:--:|---:|
| A Bloom 1% (current) | 6,314,327 | 6,316,275 | 14.8 s | no | 1.013% |
| B Bloom 0.1% | 9,471,475 | 9,474,383 | 19.7 s | no | 0.101% |
| Bloom 0.01% | 12,628,622 | 12,632,495 | 23.9 s | no | 0.011% |
| C sorted uint32 | 21,080,472 | **9,640,948** | 0.02 s | **yes** | 0% |
| D /16 + uint32 | 21,342,620 | 9,700,048 | 0.03 s | **yes** | 0% |
| E /16 + uint16 (L3EXACT1) | 10,802,482 | 10,044,860 | 0.06 s | **yes** | 0% (0/200k) |
| E + metadata (L3EXACTM1) | 21,342,712 | 12,328,598 | 0.06 s | **yes** | 0% |

Notes: Bloom bits are high-entropy → **incompressible** (gzip ≈ raw). Sorted exact IPs
have small deltas → **compress to < half**. So the `/16`+uint16 trick wins RAM (smallest
raw) but **loses on the wire** vs plain sorted uint32 (uint16 suffixes compress worse
than uint32 deltas). All exact structures verified: every member found, 0 false
positives over 200k–1M confirmed non-members.

## 5. Performance (§6)

Workload is tiny (a few–tens of IPs per 2-minute alert run, no latency target), so
performance does not decide anything — every method answers in well under the per-run
budget (single-call p50 ranges from 0.33 µs for E to 3.1 µs for the scalar-numpy C path;
all negligible against a few-IP, 2-minute workload). For the record
(same Mac/Python, fixed seed, interleaved, median of reps):

- Single-call latency p50: **E 334 ns**, D 375 ns, Bloom ~1.6 µs, C-scalar 3.1 µs
  (C-scalar is slow only due to per-element numpy indexing; the realistic exact path is
  vectorized `np.searchsorted` at **21 M lookups/s**, ~40–70× any scalar method).
- Scalar throughput: E/D ~1.5 M/s, Bloom ~0.5 M/s.
- IP-string→int parsing (measured separately, excluded above): 5.9 M/s.
- Load/RSS: files are 6–21 MB; the decisive point is that **exact supports mmap**
  (resident = O(log n) touched pages per lookup), whereas ML-X's reader currently reads
  the whole file into RAM each process. Either structure fits 256 MiB.

## 6. False positives vs discernment (§7) — the decisive result

Base rates reproduced independently from ML-X's retained 2026-12-21 samples (per-IP API
`l3_rp_days30 >= 25`; these are API responses, **not** a feed snapshot — no historical
feed was retained, so this is not a current-feed measurement and current-feed retroactive
lookups are not treated as historical truth):

- attack sample 54/117 = **46.15%** always-on exits
- normal visitor sample 3/600 = **0.500%**
- scanner sample 0/122 = 0%
- exact likelihood ratio (attack:visitor) = **92.3**

Applying each structure's **measured** FP (observed_positive = true + (1−true)·FP):

| method | attack obs | visitor obs | **likelihood ratio** | LR loss |
|---|---:|---:|---:|---:|
| Exact | 46.15% | 0.500% | **92.3** | 1.00× |
| Bloom 0.01% | 46.16% | 0.511% | 90.3 | 1.02× |
| Bloom 0.1% | 46.21% | 0.601% | 76.9 | 1.20× |
| **Bloom 1% (current)** | 46.70% | **1.508%** | **31.0** | **2.98×** |

Because the visitor base rate is ~0.5%, a 1% structural FP triples it and **cuts the
likelihood ratio 3×**. Extra *false* "always-on exit" tags per day, by daily-unique
non-member volume:

| daily unique non-members | Bloom 1% | Bloom 0.1% | Bloom 0.01% | Exact |
|---:|---:|---:|---:|---:|
| 10,000 | 101 | 10 | 1 | 0 |
| 100,000 | 1,013 | 101 | 11 | 0 |
| 1,000,000 | 10,127 | 1,011 | 113 | 0 |

A Bloom FP is **deterministic per IP** (same hash → same verdict), so an unlucky normal
IP is mislabeled on **every** appearance — a recurring, not one-off, analyst cost
(ML-X: minutes per case). Three things stay distinct and are not conflated here:
(1) structure membership FP, (2) whether the feed's residential-proxy data is itself
correct, (3) the final attacker verdict. This study only measures (1) and its effect on
the display tag / infra-class fallback.

Limits: the attack sample is one campaign (deliberate residential-proxy use); some labels
came from NDR/block review; the 46%/0.5% are from the 12/21 API, not the current feed.

## 7. Metadata variant (§8) — exact + observation signal

`L3EXACTM1` adds two aligned `uint8` columns to the `/16`+uint16 base:
`percent_days_seen` and `last_seen_days_ago` (days since the feed's newest observation,
stored with that `reference_at` in the header so a consumer can age it). On the real
set: observed-days {25:0.54M … 30:2.31M}; days-ago {0:4.71M, 1:0.28M, …, 6:7k}. Sizes:
membership 10.8/10.0 MB, +percent 16.1/11.7 MB, **+percent+days 21.3/12.3 MB (raw/gzip)**.
Lookup verified exact. This replaces a bare `MAYBE` with, e.g.,
`{"membership":"MATCH","percent_days_seen":96,"last_seen_days_ago":1}`.

## 8. File format `L3EXACT1` (`scripts/exact_index.py`)

(`L3EXACTM1` is not a separate format — it is the metadata **profile** of `L3EXACT1`:
same magic and version, with `FLAG_META` set. See `docs/intel/exact-index-contract.md`.)

Little-endian. 72-byte header (`<8sHHQBBHQQ32s`): magic `L3EXACT1`, version=1, flags
(bit0 = has_metadata), entry_count, min_days (25), generated_at, reference_at,
source-feed sha256. Body: `/16` prefix-offset table (65537×u32) + sorted uint16 suffixes
(+ uint8 percent + uint8 days_ago if metadata). Trailer: sha256 over the body (integrity;
checked once at load, not per lookup). Reader is **mmap** + binary search within a `/16`
slice; stdlib only; atomic write; rejects unsorted/duplicate input, IPv6/invalid queries,
truncated files, and version mismatch (see `tests/test_exact_index.py`, §4.4 edge cases).

## 9. Backward compatibility & rollback (critical)

ML-X's reader treats an unknown magic as "no file" and **silently drops the tag**. So:

1. **Do not** overwrite the published `alwayson.bloom` bytes with a different-magic
   format while ML-X still reads it — the tag would vanish with no error.
2. Produce the exact index as a **new file** (e.g. `alwayson.exact`) alongside the
   unchanged bloom, during a transition.
3. ML-X updates `mlx/intel.py` + its tests to read `L3EXACT1`/`L3EXACTM1` from the new
   path, verified in their environment, before the producer retires the bloom.
4. Keep the bloom for ≥1 cycle as a reversible fallback; rollback = ML-X points back to
   the bloom path (producer never stopped emitting it).
5. The public offline tool `scripts/proxy_check.py` reads `L3BLOOM1` from Drive; mirror
   both formats (or add an exact reader) before changing what it depends on.

## 10. Reproducibility

Tooling: `scripts/exact_index.py` (format), `tests/test_exact_index.py` (synthetic edge
cases), `scripts/exact_index_bench.py` (size/FP/latency given a sorted-uint32 file).
Ground truth (5,270,115 sorted-unique uint32) sha256 `2ae6559f…b171c24`; source feed
sha256 `31c8495c…806743c`. Real feed data and investigation IPs are **not** committed.
Numbers above are from the real feed via in-cluster analysis + local build/bench.
