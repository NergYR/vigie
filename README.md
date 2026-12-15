<p align="center">
  <img src="web/static/favicon.svg" width="72" alt="Vigie">
</p>

<h1 align="center">Vigie</h1>

<p align="center">
  <b>Real-time vulnerability watch board.</b><br>
  CVEs, vendor advisories, blog posts and exploitation signals — merged, scored and
  correlated with <i>your</i> perimeter, on one screen.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="docs/configuration.md">Configuration</a> ·
  <a href="docs/sources.md">Sources</a> ·
  <a href="docs/deployment.md">Kubernetes</a> ·
  <a href="docs/api.md">API</a> ·
  <a href="docs/glpi.md">GLPI</a> ·
  <a href="README.fr.md">Français</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-single%20static%20binary-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go">
  <img src="https://img.shields.io/badge/RAM-~25%20MB%20idle-2ecc71?style=flat-square" alt="RAM">
  <img src="https://img.shields.io/badge/deps-0%20services-2ecc71?style=flat-square" alt="no external services">
  <img src="https://img.shields.io/badge/Kubernetes-Helm%20%7C%20Kustomize-326CE5?style=flat-square&logo=kubernetes&logoColor=white" alt="Kubernetes">
  <img src="https://img.shields.io/badge/license-Apache--2.0-blue?style=flat-square" alt="License">
</p>

![Wall screen](docs/img/wall.png)

---

## Why Vigie?

Most vulnerability feeds answer *"what was published?"*. A SOC hotline, a CERT or a
lone admin needs to know **"does this concern me, and how urgently?"** — before
someone else calls to tell them.

Vigie watches official databases **and** the places where news breaks first (vendor
PSIRT pages, vendor blogs, CERT bulletins, security news), merges everything about the
same vulnerability into a single record, and puts what matters to *you* on top.

> *Is EndoriumFort impacted by the Docker advisory published 20 minutes ago on the
> Docker blog, hours before NVD has analysed it?* — Vigie lights up the
> **EndoriumFort** tile on the wall, flashes the screen and pings the on-call channel.

## Highlights

| | |
|---|---|
| **20+ public sources, preconfigured** | NVD, CISA KEV, ENISA EUVD, GitHub advisories, CERT-FR (alertes & avis), CERT-EU, CISA advisories, ZDI, Microsoft MSRC, Cisco, Fortinet, Palo Alto, Kubernetes, GitLab, Chrome, Docker, Ubuntu, Debian, Siemens, BleepingComputer… every one can be tuned or disabled with two lines of YAML. |
| **Scrape anything** | Vendor blog without feed? Point CSS selectors at it. Proprietary JSON API? Map it with dotted paths. RSS, Atom, RDF and JSON Feed are all supported. `vigie test-source` shows what a scraper extracts, without storing anything. |
| **Full-article reading** | `followLinks: true` reads the full advisory/blog post behind a feed item to extract every CVE, CVSS score, severity and *"exploited in the wild"* wording. |
| **Cross-source fusion** | A CVE seen on a vendor blog, then NVD, then KEV is **one** record with the best data from each, and a timeline of who reported it first. |
| **Lead time** | Vigie measures which source reported each vulnerability first and how long before official publication. The *Fastest sources* widget tells you which feeds are worth their weight. |
| **Your perimeter** | Declare assets (vendor/product, CPE, package, purl, keywords) or **upload an SBOM** (CycloneDX / SPDX). Version ranges are checked (`27.5.0` vs `< 28.0.2`) so patched versions don't raise alarms. |
| **Explainable priority score** | 0-100 from CVSS, EPSS, CISA KEV, exploitation signals, perimeter hit (weighted by asset criticality) and freshness. Weights are yours to change. |
| **Escalations, not just news** | A 2-day-old CVE that lands in KEV, gets exploited, or suddenly matches your SBOM comes back to the top and triggers alerts. |
| **Wall mode for TVs** | `/wall`: big counters, perimeter tiles that pulse on alert, rotating priority lists, ticker, full-screen flash (and optional sound) on new critical items. Live over Server-Sent Events. |
| **Notifications** | Slack, Microsoft Teams, Discord, Mattermost, ntfy, Gotify or generic webhook (SOAR), each with its own filter, batched into digests — never a flood. |
| **Customise everything** | Title, logo, colors, fonts, custom CSS, 4 themes, wall widgets and layout, saved views, language (EN/FR), scoring weights, sources. Configuration is **hot-reloaded**. |
| **Built to last, built light** | Go, a single static binary (~17 MB image, ~25 MB RAM at idle), embedded SQLite with full-text search. No Python, no Node at runtime, no database server, no message queue, no build step for the UI. |

![Board](docs/img/board.png)

## Quick start

**Try it with fictional data (no network needed):**

```bash
docker run --rm -p 8080:8080 ghcr.io/nergyr/vigie demo
```

Open <http://localhost:8080> (dashboard) and <http://localhost:8080/wall> (TV mode).

**Run it for real:**

```bash
docker run -d --name vigie -p 8080:8080 -v vigie-data:/data \
  -e VIGIE_ADMIN_TOKEN=$(openssl rand -hex 20) \
  ghcr.io/nergyr/vigie
```

Sources start fetching within seconds. Add your perimeter and alerts in a
configuration file ([example](examples/vigie.yaml)):

```bash
docker run -d -p 8080:8080 -v vigie-data:/data -v $PWD/vigie.yaml:/etc/vigie/vigie.yaml:ro \
  ghcr.io/nergyr/vigie serve -config /etc/vigie/vigie.yaml
```

**Kubernetes:**

```bash
helm install vigie oci://ghcr.io/nergyr/charts/vigie -n vigie --create-namespace
# or, without Helm:
kubectl apply -k deploy/kubernetes
```

See [docs/deployment.md](docs/deployment.md) (ingress, SSE, persistence, network policy, monitoring).

**From source** (Go ≥ 1.26):

```bash
make build && ./vigie demo
```

## A five-minute configuration

```yaml
assets:
  - name: EndoriumFort
    criticality: critical
    components:
      - {vendor: docker, product: docker}
      - {product: openssl, version: "3.0.13"}
      - {package: "pkg:golang/golang.org/x/crypto@v0.31.0"}
    sbom: [endoriumfort.cdx.json]          # syft <image> -o cyclonedx-json

sources:
  - name: nvd
    interval: 10m
  - name: my-vendor-psirt                  # a page without RSS
    type: scrape
    url: https://vendor.example/security
    vendor: acme
    scrape: {item: "article", title: "h2", link: "a", date: "time", dateAttr: datetime}

notifiers:
  - name: soc
    type: teams
    url: ${TEAMS_WEBHOOK}
    filter: {matchedOnly: true, minSeverity: high}

ui:
  title: Hotline Cyber
  language: fr
  wall: {hoursWindow: 48, widgets: [counters, perimeter, critical:2x2, kev:1x2, timeline, vendors]}
```

Full reference: [docs/configuration.md](docs/configuration.md) ·
writing scrapers: [docs/sources.md](docs/sources.md).

## How it works

```mermaid
flowchart LR
  subgraph Sources
    A[NVD / EUVD / GHSA APIs]
    B[CISA KEV]
    C[CERT & vendor RSS/Atom]
    D[Vendor pages<br/>CSS scraping]
    E[Any JSON API]
  end
  A & B & C & D & E --> F[Fetcher<br/>ETag / If-Modified-Since<br/>item fingerprints]
  F --> G[Extraction<br/>CVE ids, CVSS, severity,<br/>exploitation wording]
  G --> H[Fusion by CVE / alias]
  H --> I[Perimeter matching<br/>CPE, purl, versions, SBOM]
  I --> J[Priority score<br/>CVSS · EPSS · KEV · perimeter]
  J --> K[(SQLite + FTS5)]
  K --> L[REST API · Atom · CSV]
  J --> M[SSE live stream]
  J --> N[Notifiers]
  M --> O[Dashboard & wall screens]
  P[EPSS enrichment<br/>FIRST.org] --> J
```

* **Polite and cheap:** conditional HTTP requests, per-item fingerprints (an RSS item is
  processed once), jittered schedules, bounded concurrency, NVD rate limits respected.
* **Idempotent:** re-reading a feed never creates duplicates nor re-alerts.
* **No false "new":** items found during the first fetch of a source, or old CVEs
  re-analysed by NVD, keep their real publication date instead of flooding the board.

## Comparison

| | Vigie | Feed reader | NVD / vendor portals | Commercial VI platforms |
|---|:-:|:-:|:-:|:-:|
| Vendor blogs & pages scraping | ✅ | partial | ❌ | ✅ |
| One record per CVE across sources | ✅ | ❌ | ❌ | ✅ |
| Your assets / SBOM correlation | ✅ | ❌ | ❌ | ✅ |
| KEV + EPSS prioritisation | ✅ | ❌ | partial | ✅ |
| Wall / TV mode with live push | ✅ | ❌ | ❌ | rare |
| Self-hosted, air-gap-friendly, ~25 MB RAM | ✅ | ✅ | — | ❌ |
| Open source | ✅ | varies | — | ❌ |

## Keyboard shortcuts

`/` search · `Esc` close · `w` toggle wall mode · `r` refresh · `f` fullscreen (wall)

## Roadmap

- [ ] More built-in vendor sources (VMware/Broadcom, Citrix, Ivanti, SAP, Juniper, Apple…) — contributions welcome, it is just YAML
- [ ] OSV ecosystem feeds and CVE List V5 (CNA data within minutes)
- [ ] Optional OIDC login and per-team views
- [ ] Ticketing integrations (GitLab/GitHub issues, Jira) from the "handled" workflow
- [ ] Optional PostgreSQL backend for HA deployments

## Contributing

Issues and pull requests are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
Adding a source to the built-in catalog is usually a few lines in
[`internal/config/default.yaml`](internal/config/default.yaml).

Security issues: see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE). Data fetched from third-party sources remains subject to their own terms of use.
