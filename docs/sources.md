# Sources

Every source is a YAML entry. Common fields:

| Field | Description |
|---|---|
| `name` | Unique identifier (also used to override a built-in source). |
| `type` | `nvd`, `kev`, `euvd`, `ghsa`, `rss`, `scrape`, `json`. |
| `enabled` | Default `true`. |
| `category` | Free label shown in the UI (`official`, `vendor`, `community`, `news`…). |
| `url` | Feed / page / API URL. |
| `interval` | Polling interval (default `30m`, minimum `1m`). |
| `apiKey` | API key (NVD: `apiKey` header; GHSA and JSON: `Authorization: Bearer`). |
| `headers` | Extra HTTP headers. |
| `vendor`, `product` | Default affected vendor/product for items of this source. Important for perimeter matching of vendor feeds. |
| `severity` | Default severity (e.g. `critical` for CERT-FR *alertes*). |
| `include` / `exclude` | Keep items whose title/summary contains any `include` word, drop those containing any `exclude` word (case-insensitive). |
| `requireCVE` | Drop items without any CVE identifier. |
| `followLinks` | Download the page behind each new item and analyse its full text. |
| `severityKeywords` | Map `critical/high/medium/low/exploited` → words revealing it. |
| `minSeverity` | Drop lower-severity items at ingestion (KEV/exploited items are always kept). |
| `maxItems` | Max items processed per run (default 200). |
| `lookback` | API sources: window of the first fetch (default `72h`). |

## How feed items become vulnerabilities

For `rss`, `scrape` and `json` sources:

1. Each item gets a fingerprint (link + title + date). Items already processed are
   skipped: polling every few minutes costs almost nothing, and the feed itself is
   fetched with `If-None-Match` / `If-Modified-Since`.
2. `include` / `exclude` filters are applied.
3. With `followLinks`, the article is downloaded and its main content (`article`, `main`,
   or `scrape.detail`) is extracted.
4. CVE identifiers are extracted. Text analysis detects explicit severity labels
   (`Severity: Critical`, `Sévérité : élevée`…), CVSS scores (`CVSS v3.1 base score 9.8`)
   and exploitation wording (`exploited in the wild`, `zero-day`, `activement exploitée`…).
   A bare "critical" in a sentence is *not* taken as a severity.
5. **One record per CVE** is emitted and merged with what other sources know. Items
   mentioning more than 3 CVEs (digests, Patch Tuesday articles) do not propagate their
   severity / exploitation wording to each CVE.
6. An item without CVE becomes a standalone advisory (`source:hash`) — vendor bulletins
   and news are often published before a CVE is assigned.

## `rss`

RSS 2.0, RSS 1.0 (RDF), Atom and [JSON Feed](https://jsonfeed.org). Charsets other than
UTF-8 are handled.

```yaml
- name: vendor-blog
  type: rss
  url: https://blog.vendor.example/security/feed
  vendor: vendor
  followLinks: true
  include: [security, vulnerability, CVE-]
```

## `scrape`

For pages without a feed. CSS selectors (jQuery-like, via goquery):

```yaml
- name: acme-psirt
  type: scrape
  url: https://www.acme.example/psirt
  vendor: acme
  scrape:
    item: "table.advisories tbody tr"    # one element per advisory (required)
    title: "td:nth-child(2)"             # default: the item's own text
    link: "td:nth-child(2) a"            # default: first <a href> in the item,
                                         #   else page URL + #id of the item
    linkAttr: href
    date: "td:nth-child(4)"
    dateAttr: ""                         # e.g. "datetime" for <time datetime=...>
    dateFormat: "02/01/2006"             # Go layout, tried before the built-in ones
    severity: "td:nth-child(3)"
    id: "td:nth-child(1)"
    summary: ""                          # selector, or "::next" (see below)
    detail: "div.advisory-body"          # main content when followLinks is on
  followLinks: true
```

`summary: "::next"` takes the text of the elements **following** the item until the next
item — perfect for blog-like pages with one heading per bulletin:

```yaml
- name: docker-security
  type: scrape
  url: https://docs.docker.com/security/security-announcements/
  vendor: docker
  scrape: {item: "article h2, main h2", summary: "::next"}
```

When no date selector is given, an ISO (`2025-08-20`) or English (`August 20, 2025`) date
is searched in the title and the first lines of the summary.

### Tuning a scraper

```bash
vigie test-source acme-psirt -config vigie.yaml
```

prints the extracted vulnerabilities as JSON and stores nothing. Iterate on the
selectors until it looks right, then let the server pick it up (hot reload).

## `json`

Any JSON API, mapped with dotted paths. Arrays are traversed transparently
(`cves.id` returns every id of every element of `cves`), a numeric segment indexes an
array (`refs.0`).

```yaml
- name: acme-api
  type: json
  url: https://api.acme.example/v1/advisories
  apiKey: ${ACME_API_KEY}
  json:
    items: data.advisories   # path to the array ("" = the root is the array)
    id: advisoryId
    title: title
    summary: summary
    link: url
    published: firstPublished
    modified: lastUpdated
    severity: severity
    cvss: cvss.baseScore
    cves: cves.id            # list of CVE ids (also extracted from id/title/summary)
    vendor: vendor.name
    product: affectedProducts.name
```

## API sources

| Type | Notes |
|---|---|
| `nvd` | NVD CVE API 2.0, incremental on `lastModified`. Without API key: 6 s between pages (public rate limit). Free key: <https://nvd.nist.gov/developers/request-an-api-key>. CPE configurations become products with version ranges. Rejected CVEs are skipped. |
| `kev` | CISA Known Exploited Vulnerabilities JSON. Every entry is flagged KEV + exploited; ransomware use and due date become tags. |
| `euvd` | ENISA EU Vulnerability Database. Brings CNA vendor/product data before NVD analysis, and EPSS. A URL containing `exploited` flags items as exploited. |
| `ghsa` | GitHub Advisory Database (reviewed advisories), with package ecosystems and version ranges — the best source for SBOM matching. Optional token raises the rate limit. |

## Built-in catalog

`vigie config sources` lists the effective catalog. Contributions of new public sources
are very welcome: add them to [`internal/config/default.yaml`](../internal/config/default.yaml)
(disabled by default if noisy) and run `go test ./internal/config`.
