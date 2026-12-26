# Privacy & shared egress: Cloudflare + Apple iCloud Private Relay

Apple iCloud Private Relay and Cloudflare publish official IP lists. iCloud Private Relay is a
**shared / privacy egress** service — a user's traffic exits from an IP the user does not own —
which is the same relay-egress category as Globalping / Check-Host, and a **different** category
from the mainstream-cloud **hosting** ranges this repo excludes. So this is a **context layer,
never a detection / block list**: blocking these IPs blocks ordinary Apple users.

Produced by `scripts/collect_privacy_egress.py`, refreshed daily by
`.github/workflows/privacy-egress.yml`. Besides the classified `privacy-egress.csv` (+ `…-kr.csv`)
it emits, for consumers, a per-source **membership** file (`privacy-membership-v1.csv.gz`, origin
A/B/C/D so they can reconstruct and reproduce their own classification), a **manifest**, and a daily
**status** file. The producer/consumer contract is
[docs/contracts/privacy-egress-v1.md](../contracts/privacy-egress-v1.md). The raw 150k–285k-row
source lists are not committed; only the classified/collapsed context and membership are.

## Sources (public, free)

| | URL | content |
|---|---|---|
| A — CF geofeed | `https://api.cloudflare.com/local-ip-ranges.csv` | Cloudflare edge ranges with geolocation (RFC 8805 CSV) |
| B — Apple relay | `https://mask-api.icloud.com/egress-ip-ranges.csv` | iCloud Private Relay egress ranges with geolocation |
| C — CF proxy | `https://www.cloudflare.com/ips-v4`, `…/ips-v6` | Cloudflare's own published proxy/edge CIDRs |
| D — AS13335 | `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335` | Cloudflare's BGP-announced prefixes (membership only; **not** a risk list) |

Set algebra is done on integer address intervals (not CIDR string comparison); IPv4 and IPv6 both,
collapsed per `(class, country)`.

## Classes

Let `CF_ALL = A ∪ C` (Cloudflare geofeed ∪ Cloudflare's own proxy ranges).

| class | operation | country | meaning |
|---|---|---|---|
| `APPLE_PRIVATE_RELAY` | `B − CF_ALL` | Apple | Apple egress not inside Cloudflare — genuine shared egress |
| `CF_APPLE_RELAY` | `B ∩ CF_ALL` | Apple | Apple's Private Relay second hop that runs on Cloudflare |
| `CF_RESIDUAL` | `C − B` | — | Cloudflare's own published proxy/edge ranges, minus Apple |
| `CF_GEOFEED_RESIDUAL` | `A − B` | geofeed | Cloudflare geofeed minus Apple — country-tagged analysis candidate |

An Apple range that only **partially** overlaps Cloudflare is split at the exact boundary (an
Apple `/24` half-inside Cloudflare yields a `/25` `CF_APPLE_RELAY` + a `/25` `APPLE_PRIVATE_RELAY`),
not attributed whole to Cloudflare. `CF_RESIDUAL` (Cloudflare's small published proxy set) and
`CF_GEOFEED_RESIDUAL` (the full geofeed) have different sources/meaning and **may overlap** — they
are kept separate, not de-duplicated. Invariants held at build: `CF_APPLE_RELAY ∩ APPLE_PRIVATE_RELAY
= ∅`, `CF_APPLE_RELAY ∪ APPLE_PRIVATE_RELAY = B`, `CF_GEOFEED_RESIDUAL ⊆ A`, and both residuals are
disjoint from `B`.

## Caveats — read before using

- **`CF − Apple` is NOT WARP.** Cloudflare's edge IPs serve many products; most of that range is
  **inbound CDN / reverse proxy** (clients → Cloudflare → origin), not an egress a requester
  borrows. `CF_GEOFEED_RESIDUAL` (`A − B`) is only an **analysis candidate** — "Cloudflare geofeed
  with the Apple-confirmed ranges removed" — and is **not** asserted to be WARP or even egress.
  Cloudflare WARP (consumer VPN) egress is **not** in any of these public lists; a WARP verdict
  requires behavioural observation and is left to the consumer.
- **Cloudflare Workers** are identified by a `CF-Worker` request header on a trusted path, not by
  IP — also out of scope for these lists.
- **Geolocation is self-reported** by the vendor feeds and can be wrong or anycast (e.g. `AQ`
  placeholders in Apple's list). `country` here is hunting context, not proof of location.
- **Context only.** These ranges are deliberately kept out of `generated/detection/*`, the
  incident IOC set, and every Sigma / Logpresso rule. A match means "this IP is a shared/privacy
  egress", not "malicious".

## Role split

`anonymous-vps` produces this public context (same producer/consumer split as Globalping /
Check-Host); downstream consumers (e.g. ML-X) pull `generated/context/privacy-egress*.csv` and
match it against their own access logs + behavioural signals. WARP-candidate and Worker-header
classification live on the consumer side, not here.

## Sources / references

- <https://blog.cloudflare.com/cloudflare-servers-dont-own-ips-anymore>
- <https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/>
- Apple iCloud Private Relay egress ranges (geofeed above)
