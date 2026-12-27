# Deploy runbook — resi-proxy

Targets the internal DFIRtx dev cluster (`KUBECONFIG=~/.kube/dfirtx-dev.yaml`). No private
registry, so the service runs **no-build**: public `python:3.12-slim` + `rclone/rclone` images,
app code from a ConfigMap, numpy installed at pod start. Nothing downloads the 1.69 GB feed to
the Mac — the feed is pulled in-cluster.

> **Status (2026-12-26):** deployed and validated end-to-end against a synthetic feed; the lookup
> server is waiting for the first real feed. First real pull + the ML-X sha256 bloom compare run
> at the next Layer3 window — the CronJob pulls at **08:45 UTC (17:45 KST)**, just after the
> vendor's daily ~08:13 UTC feed regeneration, so each pull gets the freshest feed. ML-X suspends
> `mlx-intel-bloom` beforehand (see §4).

## 0. Render the template (internal values stay out of git)

`resi-proxy.yaml` has `__PLACEHOLDERS__` (NFS server/export, worker node to avoid, NodePort).
Fill them from values kept **outside the repo**, e.g. an untracked overlay + `sed`:

```sh
export NFS_SERVER=... NFS_EXPORT=... WORKER_EXCLUDE=... NODEPORT=...
sed -e "s|__NFS_SERVER__|$NFS_SERVER|g" -e "s|__NFS_EXPORT__|$NFS_EXPORT|g" \
    -e "s|__WORKER_EXCLUDE__|$WORKER_EXCLUDE|g" -e "s|__NODEPORT__|$NODEPORT|g" \
    resi-proxy.yaml > /tmp/resi-proxy.rendered.yaml
```

The NAS dirs must exist once: `resi-proxy/feed/` under the export (a `busybox` pod mounting the
export root + `mkdir -p` is enough).

## 1. ConfigMap, Secrets, apply

```sh
# App code (no image build):
kubectl -n resi-proxy create configmap resi-proxy-code \
  --from-file=bloom.py=../app/bloom.py --from-file=refresh.py=../app/refresh.py --from-file=server.py=../app/server.py
# Layer3 feed API key:
kubectl -n resi-proxy create secret generic resi-proxy-layer3 \
  --from-literal=LAYER3_INTEL_API_KEY="$(grep ^LAYER3_INTEL_API_KEY= ~/Downloads/.env | cut -d= -f2-)"
# Google Drive publish credential (rclone remote "gdrive"):
kubectl -n resi-proxy create secret generic resi-proxy-rclone \
  --from-file=rclone.conf=/Users/1004276/Downloads/rclone.conf
kubectl apply -f /tmp/resi-proxy.rendered.yaml
```

When the code changes, recreate the ConfigMap (`create ... --dry-run=client -o yaml | kubectl apply -f -`)
and restart the Deployment / let the next CronJob pick it up.

## 2. First real feed + bloom (next Layer3 window)

The `resi-proxy-refresh` CronJob is the single puller. At the window it: pulls the feed to
`…/resi-proxy/feed/residential_proxies.csv.gz`, builds the always-on bloom to
`…/mlx/mlx-mlx-work/intel/resi-proxy/alwayson.bloom` (+ `.feed.json`), and the rclone container
mirrors **both the feed and the bloom** to Google Drive (`gdrive:resi-proxy/residential_proxies.csv.gz`,
`…/alwayson.bloom`, `…/alwayson.bloom.feed.json`; overwrite → stable links, constant quota). The
lookup server loads the feed on its mtime poll.

Public Drive link (one-off, after the first upload):

```sh
kubectl -n resi-proxy create job drive-link --image=rclone/rclone:latest --dry-run=client -o yaml \
  # ...mount resi-proxy-rclone, run: rclone --config /config/rclone/rclone.conf link gdrive:resi-proxy/residential_proxies.csv.gz
```

(The refresh's publish container also logs `PUBLIC_LINK:` on each upload.)

## 3. Verify the bloom is byte-exact with ML-X's

ML-X mounts `…/resi-proxy/feed` read-only in a validation pod, rebuilds the bloom from the same
feed with their builder (`--csv --ip-field ip --days-field percent_days_seen --min-days 83 --fpr 0.01`),
and sha256-compares it to our `…/intel/resi-proxy/alwayson.bloom`. Equal → transition; differ → stop.

## 4. Verify the service

```sh
curl -s "http://<node>:$NODEPORT/stats"
curl -s "http://<node>:$NODEPORT/lookup?ip=<known-exit>"   # is_residential_proxy:true + metadata
curl -s "http://<node>:$NODEPORT/lookup?ip=1.1.1.1"        # is_residential_proxy:false expected
```

## 5. Transition (agreed with ML-X)

- Before the window ML-X suspends `mlx-intel-bloom` (ns mlx) so our CronJob gets the single pull.
- After our refresh writes the bloom, ML-X self-detects it on NFS, runs the §3 sha256 compare, and
  on a match repoints its alert pod `INTEL_BLOOM` to `/work/intel/resi-proxy/alwayson.bloom`.
- ML-X keeps its CronJob **suspended (not deleted)** so the switch is reversible.

## Known issues

- **rclone can't persist a refreshed Drive token.** The publish container mounts `rclone.conf` from
  a read-only Secret, so when rclone tries to write back a refreshed OAuth token it logs
  `Failed to save config ... read-only file system`. Uploads still succeed while the current token is
  valid, but a future refresh-and-persist would fail. Left as-is for now; when fixed, give rclone a
  writable config (copy the Secret to an emptyDir at start, or pre-refresh the token out of band).
- **Lookup memory sizing.** The feed is ~80M rows. `server.py` streams it into compact columnar
  arrays (ip `uint32` sorted + an index permutation, `last_seen` as an offset from a base, `percent`
  `uint8`, and `data_sources` as per-provider-number CSR codes with a small code→number table —
  coding the whole combination would need millions of table entries). Measured load peak ≈ 3.77Gi,
  steady ≈ 3.1Gi → `limits.memory 4.5Gi`, `requests.memory 3Gi`. Reload releases the previous dataset
  before building the new one (brief not-ready window) so peak stays ~1×, not 2×, on the tight node.
