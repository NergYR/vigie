# Deployment

Vigie is a single static binary with an embedded database. It needs:

* outbound HTTPS to the sources you enable (and to your notification endpoints);
* a small persistent volume (a year of NVD + every other source fits in a few hundred MB);
* **one replica** — the embedded SQLite database lives on a `ReadWriteOnce` volume. Use
  the `Recreate` strategy (the provided manifests do).

Typical footprint: ~25 MB RAM at idle, 50-100 MB while ingesting a large NVD window,
a few millicores of CPU.

## Helm

```bash
helm install vigie oci://ghcr.io/nergyr/charts/vigie -n vigie --create-namespace -f my-values.yaml
```

`my-values.yaml`:

```yaml
config:                       # = the Vigie configuration file, hot-reloaded
  server:
    baseURL: https://vigie.example.org
  assets:
    - name: EndoriumFort
      criticality: critical
      components:
        - {vendor: docker, product: docker}
  notifiers:
    - name: soc
      type: slack
      url: ${SLACK_WEBHOOK}
      filter: {matchedOnly: true, minSeverity: high}

secrets:                      # exposed as environment variables
  NVD_API_KEY: "..."
  SLACK_WEBHOOK: "https://hooks.slack.com/..."
  # VIGIE_ADMIN_TOKEN is generated (and kept across upgrades) when empty

ingress:
  enabled: true
  className: nginx
  annotations:
    nginx.ingress.kubernetes.io/proxy-buffering: "off"      # live stream (SSE)
    nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"
  hosts:
    - host: vigie.example.org
      paths: [{path: /, pathType: Prefix}]
  tls:
    - secretName: vigie-tls
      hosts: [vigie.example.org]

serviceMonitor:
  enabled: true               # Prometheus Operator
networkPolicy:
  enabled: true               # ingress on 8080, egress DNS + 443 only
```

Retrieve the admin token:

```bash
kubectl -n vigie get secret vigie -o jsonpath='{.data.VIGIE_ADMIN_TOKEN}' | base64 -d
```

Use `existingSecret` to manage secrets with sealed-secrets / external-secrets, and
`extraConfigFiles` to ship SBOM files next to the configuration
(`assets[].sbom: [myapp.cdx.json]`).

## Kustomize / plain manifests

```bash
# edit deploy/kubernetes/vigie.yaml and deploy/kubernetes/secrets.env
kubectl apply -k deploy/kubernetes
```

The namespace is labelled `pod-security.kubernetes.io/enforce: restricted`; the pod runs
as non-root with a read-only root filesystem and no capabilities.

## Configuration changes

The configuration is mounted from a ConfigMap **as a directory** (no `subPath`), so
updates propagate into the pod (within ~1 minute, kubelet sync) and Vigie reloads them
automatically. Sources are rescheduled, assets re-correlated, notifiers updated — no
restart. Secret changes do restart the pod (checksum annotation).

## Reverse proxies and the live stream

The UI receives updates over Server-Sent Events on `/api/v1/stream`. Proxies must not
buffer it and must allow long-lived connections:

* **ingress-nginx:** `proxy-buffering: "off"`, `proxy-read-timeout: "3600"` (Vigie also
  sends `X-Accel-Buffering: no` and a keep-alive comment every 25 s).
* **Traefik:** works out of the box.
* **HAProxy:** `timeout tunnel 1h`.

If the stream is cut, the UI reconnects automatically and wall screens also refresh
every minute.

## Wall screens

Open `https://vigie.example.org/wall` on the TV (kiosk mode: `chromium --kiosk`). With a
read token: open `https://vigie.example.org/wall?token=…` once, a cookie keeps the
screen authenticated. Press `f` for fullscreen. The page reloads itself every 6 hours to
pick up new versions.

## Air-gapped / restricted networks

* Set `http.proxy` (or `HTTPS_PROXY`) to go through your egress proxy.
* Disable sources you cannot reach (`enabled: false`) or point them at internal mirrors.
* Point `enrichment.epssURL` to a mirror, or disable EPSS.
* With `networkPolicy.enabled`, egress is limited to DNS and port 443.

## Backups

The database is a single SQLite file (`/data/vigie.db`, WAL mode). Everything it holds
can be re-fetched from the sources, except acknowledgements and SBOMs uploaded through
the API. Back it up with a volume snapshot, or `sqlite3 vigie.db ".backup backup.db"`.

## Monitoring

`/metrics` (Prometheus format): runs, items and new items per source, last success
timestamp and duration per source, stored vulnerabilities, notifications by status,
connected live clients. `/healthz` (liveness) and `/readyz` (database reachable).

Example alert:

```yaml
- alert: VigieSourceStale
  expr: time() - vigie_source_last_success_seconds > 6 * 3600
  labels: {severity: warning}
  annotations: {summary: "Vigie source {{ $labels.source }} has not succeeded for 6h"}
```
