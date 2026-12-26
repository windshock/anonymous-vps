# Privacy & shared egress: Cloudflare + Apple iCloud Private Relay

Apple iCloud Private Relay and Cloudflare publish official IP lists. iCloud Private Relay is a
**shared / privacy egress** service — a user's traffic exits from an IP the user does not own —
which is the same relay-egress category as Globalping / Check-Host, and a **different** category
from the mainstream-cloud **hosting** ranges this repo excludes. So this is a **context layer,
never a detection / block list**: blocking these IPs blocks ordinary Apple users.

Produced by `scripts/collect_privacy_egress.py` → `generated/context/privacy-egress.csv`
(+ `…-kr.csv`), refreshed daily by `.github/workflows/privacy-egress.yml`. The raw 150k–285k-row
source lists are not committed; only the classified, collapsed context is.

## Sources (public, free)

| | URL | content |
|---|---|---|
| A — CF geofeed | `https://api.cloudflare.com/local-ip-ranges.csv` | Cloudflare edge ranges with geolocation (RFC 8805 CSV) |
| B — Apple relay | `https://mask-api.icloud.com/egress-ip-ranges.csv` | iCloud Private Relay egress ranges with geolocation |
| C — CF proxy | `https://www.cloudflare.com/ips-v4`, `…/ips-v6` | Cloudflare's own published proxy/edge CIDRs |

Set algebra is done on integer address intervals (not CIDR string comparison); IPv4 and IPv6 both,
collapsed per `(class, country)`.

## Classes

| class | definition | meaning |
|---|---|---|
| `APPLE_PRIVATE_RELAY` | an Apple-listed egress range **not** inside Cloudflare's ranges | genuine shared egress — many users exit here |
| `CF_APPLE_RELAY` | an Apple-listed egress range that **is** inside Cloudflare's ranges | Apple's Private Relay second hop partly runs on Cloudflare |
| `CF_RESIDUAL` | Cloudflare's own published proxy/edge CIDRs, minus Apple's list | Cloudflare edge — **mostly inbound CDN, not egress** (see caveats) |

## Caveats — read before using

- **`CF − Apple` is NOT WARP.** Cloudflare's edge IPs serve many products; most of that range is
  **inbound CDN / reverse proxy** (clients → Cloudflare → origin), not an egress a requester
  borrows. We label Cloudflare's *own published* ranges `CF_RESIDUAL` and do **not** assert they
  are egress. Cloudflare WARP (consumer VPN) egress is **not** in any of these public lists; a
  `CF_WARP_CANDIDATE` verdict would require behavioural observation and is left to the consumer.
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
