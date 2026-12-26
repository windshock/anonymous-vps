# Deploy runbook — resi-proxy

Deploy targets the internal DFIRtx dev cluster (`KUBECONFIG=~/.kube/dfirtx-dev.yaml`).
Nothing here downloads the 1.69 GB feed to the Mac — first data comes from ML-X's NFS drop.

## 0. Fill the template (internal values stay out of git)

`resi-proxy.yaml` has `__PLACEHOLDERS__`. Render a deploy copy with the real internal values
(NFS server/export, worker node to avoid, registry, tag, NodePort) kept **outside the repo**,
e.g. an untracked `~/.config/resi-proxy/overlay.env` + `envsubst`, or a private kustomize overlay:

```sh
# values live only on disk, never committed:
export NFS_SERVER=... NFS_EXPORT=... WORKER_EXCLUDE=... REGISTRY=... TAG=$(date +%Y%m%d-%H%M) NODEPORT=...
sed -e "s|__NFS_SERVER__|$NFS_SERVER|g" -e "s|__NFS_EXPORT__|$NFS_EXPORT|g" \
    -e "s|__WORKER_EXCLUDE__|$WORKER_EXCLUDE|g" -e "s|__REGISTRY__|$REGISTRY|g" \
    -e "s|__TAG__|$TAG|g" -e "s|__NODEPORT__|$NODEPORT|g" resi-proxy.yaml > /tmp/resi-proxy.rendered.yaml
```

## 1. Image, namespace, Secret

```sh
# build + push app/ image to the cluster registry (kaniko Job or node build — confirm pattern)
kubectl apply -f /tmp/resi-proxy.rendered.yaml
kubectl -n resi-proxy create secret generic resi-proxy-layer3 \
  --from-literal=LAYER3_INTEL_API_KEY="$(grep ^LAYER3_INTEL_API_KEY= ~/Downloads/.env | cut -d= -f2-)"
# Google Drive publish credential (rclone remote "gdrive"), from the user's rclone.conf:
kubectl -n resi-proxy create secret generic resi-proxy-rclone \
  --from-file=rclone.conf=/Users/1004276/Downloads/rclone.conf
```

## 1b. Public Drive link (one-time)

The refresh CronJob publishes the raw feed to `gdrive:resi-proxy/residential_proxies.csv.gz`
(opt-in via `DRIVE_PUBLISH`; the Layer3 license permits publishing). It overwrites one file so
the link is stable and quota stays ~one feed. After the first successful upload, fetch the
"anyone with link" URL (also logged by the Job):

```sh
kubectl -n resi-proxy exec deploy/resi-proxy-lookup -- \
  rclone --config /etc/rclone/rclone.conf link gdrive:resi-proxy/residential_proxies.csv.gz
```

## 2. First load (one-time, from ML-X's 2026-12-26 pull — no pull of our own)

ML-X drops `feed.csv.gz` at `…/mlx/mlx-mlx-work/investigations/feed/20261226/feed.csv.gz`
(pod path `/work/investigations/feed/20261226/feed.csv.gz`). In a one-off pod mounting both PVCs:

```sh
cp /work/investigations/feed/20261226/feed.csv.gz /data/feed/residential_proxies.csv.gz
python /srv/app/refresh.py --bloom-only          # builds /work/intel/resi-proxy/alwayson.bloom
```

## 3. Verify the bloom is byte-exact with ML-X's

```sh
sha256sum /work/intel/resi-proxy/alwayson.bloom /work/prod/intel/alwayson.bloom
# equal  -> byte-exact; ML-X can repoint INTEL_BLOOM when ready.
# differ -> STOP: same builder + same feed must match; investigate before transition.
```

## 4. Verify the service

```sh
curl -s "http://<node>:$NODEPORT/stats"
curl -s "http://<node>:$NODEPORT/lookup?ip=<known-exit>"   # is_residential_proxy:true + metadata
curl -s "http://<node>:$NODEPORT/lookup?ip=1.1.1.1"        # is_residential_proxy:false expected
```

## 5. Transition (after ≥1 day of clean refresh+bloom)

- Our `resi-proxy-refresh` CronJob becomes the single puller.
- ML-X suspends `mlx-intel-bloom` (ns mlx) and repoints its alert pod `INTEL_BLOOM` to
  `/work/intel/resi-proxy/alwayson.bloom` (their commit).
- Until then our CronJob is 429-safe: if it races ML-X's pull it keeps the existing data.
