# Configuration reference

Vigie works **without any configuration file**: the built-in catalog of public sources
([`internal/config/default.yaml`](../internal/config/default.yaml), printed by
`vigie config default`) is always loaded first. Your file is layered on top of it.

```bash
vigie serve -config vigie.yaml          # or VIGIE_CONFIG=vigie.yaml
vigie config check -config vigie.yaml   # validate
vigie config sources -config vigie.yaml # effective source list
```

## Layering rules

* Scalar sections (`server`, `storage`, `ui`, `scoring`…) override the built-in values
  key by key.
* A source whose `name` matches a built-in source **only overrides the fields you set**:

  ```yaml
  sources:
    - {name: nvd, interval: 10m}          # keep everything else
    - {name: bleepingcomputer, enabled: false}
  ```
* `includeDefaultSources: false` starts from an empty catalog. You can still re-enable a
  built-in source by name (`- {name: cisa-kev}`) and inherit its definition.
* `${VAR}` and `${VAR:-default}` are replaced by environment variables anywhere in the
  file — use it for API keys and webhooks (Kubernetes Secrets).
* The file is **hot-reloaded** (polled every 20 s, or on `SIGHUP`, or
  `POST /api/v1/reload`). An invalid file is rejected and the previous configuration
  stays active.

## `server`

| Key | Default | Description |
|---|---|---|
| `listen` | `:8080` | Listen address (`-listen`, `VIGIE_LISTEN`). |
| `baseURL` | | Public URL, used in notification and Atom links. |
| `auth.adminToken` | `${VIGIE_ADMIN_TOKEN}` | Required for mutating endpoints (ack, run source, SBOM upload, reload, test notifier). When empty, those endpoints only accept requests from `localhost`. |
| `auth.readToken` | `${VIGIE_READ_TOKEN}` | When set, every API call and the UI require a token (`Authorization: Bearer`, `?token=`, or the cookie set by opening `/?token=…`). Ideal for wall screens: open `https://vigie/wall?token=…` once. |
| `corsOrigins` | `[]` | Origins allowed to call the API from a browser (`"*"` for any). |

## `storage`

| Key | Default | Description |
|---|---|---|
| `path` | `${VIGIE_DB:-vigie.db}` | SQLite database file (`-db`). |
| `retentionDays` | `365` | Items inactive for longer are pruned — except those matching one of your assets. |

## `http`

| Key | Default | Description |
|---|---|---|
| `timeout` | `30s` | Per-request timeout. |
| `concurrency` | `4` | Sources fetched in parallel. |
| `proxy` | `${VIGIE_HTTP_PROXY}` | Outgoing HTTP proxy (also honours `HTTPS_PROXY`). |
| `userAgent` | `Vigie/1 (+https://github.com/NergYR/vigie)` | |
| `maxBodyBytes` | `33554432` | Maximum size of a fetched document. |

## `scoring`

The priority score (0-100) is the weighted sum of the signals below, normalized by the
sum of the weights. Each weight is the number of points the signal can bring.

| Key | Default | Signal |
|---|---|---|
| `cvss` | 35 | CVSS base score / 10 (severity label when no score). |
| `epss` | 20 | EPSS percentile² (emphasises the top of the distribution). |
| `kev` | 20 | Listed in CISA KEV. |
| `exploited` | 10 | Any source reports exploitation in the wild. |
| `perimeter` | 30 | Matches one of your assets. |
| `freshness` | 5 | Published or first seen in the last 48 h (decays over 7 days). |
| `assetCriticality` | `true` | Multiply the perimeter weight by the asset criticality (critical 1, high 0.85, medium 0.6, low 0.4). |

## `enrichment`

| Key | Default | Description |
|---|---|---|
| `epss` | `true` | Fetch EPSS scores from FIRST.org for CVEs active in the last 14 days, hourly. |
| `epssURL` | `https://api.first.org/data/v1/epss` | Mirror for air-gapped setups. |

## `assets`

To build perimeters from a GLPI inventory, see [glpi.md](glpi.md).

Your perimeter. A vulnerability that matches **any** component of an asset is flagged
with 🎯, gets the perimeter weight, lights up the asset on the wall and can trigger
`matchedOnly` notifications.

```yaml
assets:
  - name: EndoriumFort
    description: PAM bastion
    owner: platform team
    criticality: critical              # critical | high | medium | low
    components:
      - {vendor: docker, product: docker}
      - {product: openssl, version: "3.0.13"}
      - {cpe: "cpe:2.3:a:nginx:nginx:1.25.3"}
      - {package: "npm:react"}
      - {package: "pkg:golang/golang.org/x/crypto@v0.31.0"}
      - {name: Guacamole, keywords: [guacamole]}
    sbom: [sbom/endoriumfort.cdx.json]  # relative to the configuration file
```

Component fields (every non-empty field must match):

| Field | Matches |
|---|---|
| `vendor`, `product` | Affected vendor/product of the vulnerability (case, spaces, `-`, `_` and `.` are ignored: `Palo Alto Networks` = `paloaltonetworks`). `product` also matches the last element of a package name. |
| `cpe` | Vendor and product of a CPE 2.3 string; a version inside the CPE is used as `version`. |
| `package` | `ecosystem:name`, a [purl](https://github.com/package-url/purl-spec), or a bare name. Matches GitHub/OSV-style package data. |
| `version` | Checked against version ranges (`>= 1.0, < 1.2.3`) and exact CPE versions. Not affected → no match. Unknown range → match flagged "version not verified". |
| `keywords` | Whole-word search in the title and summary. |
| `name` | Display label. |
| `strict` | Disable the free-text fallback (set automatically for SBOM components). |

**Free-text fallback:** while a vulnerability has no structured product data yet (fresh
CVE not analysed by NVD, vendor blog post, news article), a component also matches when
its product name appears as a whole word in the text. This is what lets a blog post
about Docker light up EndoriumFort hours before NVD.

**SBOMs** (CycloneDX or SPDX JSON) can also be uploaded at runtime:

```bash
syft ghcr.io/endorium-group/endoriumfort:latest -o cyclonedx-json > sbom.json
curl -X POST -H "Authorization: Bearer $VIGIE_ADMIN_TOKEN" \
     --data-binary @sbom.json https://vigie.example.org/api/v1/assets/EndoriumFort/sbom
```

## `sources`

See [sources.md](sources.md).

## `notifiers`

```yaml
notifiers:
  - name: soc
    type: teams            # slack | teams | discord | mattermost | ntfy | gotify | webhook
    url: ${TEAMS_WEBHOOK}
    token: ""              # ntfy / gotify / webhook bearer token
    headers: {}            # extra HTTP headers
    enabled: true
    template: ""           # optional Go text/template, one line per vulnerability
    filter:
      minSeverity: high
      minScore: 0
      minEPSS: 0
      matchedOnly: true    # only vulnerabilities touching your assets
      kevOnly: false
      exploitedOnly: false
      vendors: []
      keywords: []
      sources: []
      assets: []
```

A notifier fires when a vulnerability **starts** passing its filter: when it is new, or
when it escalates (enters KEV, becomes exploited, starts matching an asset, severity
raised, EPSS crosses 10 %). Events are batched every 20 seconds into one message (top 10
by score, then "…and N more"). Nothing is sent for items discovered during the very first
fetch of a source. Test with `POST /api/v1/notifiers/{name}/test`.

* **teams** expects a *Workflows* webhook (Adaptive Card payload).
* **ntfy**: `url` is the topic URL (`https://ntfy.sh/topic`); priority is `urgent` for
  critical or KEV items.
* **gotify**: `url` is the server base URL, `token` the application token.
* **webhook**: JSON `{source, title, text, events[], vulnerabilities[]}` with full
  records — for SOAR / automation.

Template example:

```yaml
template: '{{.Vuln.ID}} [{{upper .Vuln.Severity}}] {{trunc 80 .Vuln.Title}} → {{.Link}} {{assets .Vuln}}'
```

## `ui`

| Key | Default | Description |
|---|---|---|
| `title`, `subtitle`, `logo` | `Vigie` | Branding (logo: any https or data URL). |
| `language` | `auto` | `auto`, `en`, `fr`. |
| `theme` | `dark` | `dark`, `light`, `oled`, `contrast`. Can be forced per screen with `?theme=light`. |
| `colors` | | Map of CSS variables: `bg`, `panel`, `panel-2`, `line`, `text`, `muted`, `accent`, `critical`, `high`, `medium`, `low`, `kev`, `ok`… |
| `font` | | CSS font-family. |
| `customCSS` | | Appended to the stylesheet (`/custom.css`). |
| `timezone` | browser | IANA name, e.g. `Europe/Paris`. |
| `sound` | `false` | Beep on flash alerts in wall mode. |
| `views` | Perimeter, Exploited, Critical | Saved filters shown as tabs (same fields as notifier filters). |
| `links` | | Extra links in the navigation bar (`{name, url}`). |
| `wall.hoursWindow` | `72` | Time window of wall widgets. |
| `wall.perimeterWindow` | `30d` | Time window of the perimeter ticker and the `perimeter` widget (`72h`, `30d`, `2w`…), the same as the Perimeter page by default. |
| `wall.perimeterTicker` | `true` | Full-width perimeter news ticker above the widgets. |
| `wall.minSeverity` | `high` | Minimum severity of the priority list. |
| `wall.rotateSeconds` | `15` | Page rotation of long lists. |
| `wall.columns` | `4` | Grid columns. |
| `wall.widgets` | see below | Ordered list, `name` or `name:WxH` (columns × rows). |
| `wall.ticker` | `true` | Scrolling ticker at the bottom. |
| `wall.flashOnNew` | `true` | Full-screen flash for new critical / KEV / perimeter items. |

Wall widgets and their default size: `counters` (2x1), `perimeter` (2x1), `critical`
(priority list, 2x2), `kev` (exploited, 1x2), `vendors` (1x1), `timeline` (1x1),
`sources` (health, 2x1) and `firstreport` (fastest sources, 2x1). The defaults fill a
4 × 4 grid.

The `perimeter` widget lists impacted perimeters first, worst first, one line each with
badges for critical (red), high (orange) and exploited (🔥) vulnerabilities; perimeters
with nothing to report are grouped on one line. Pages rotate when they don't fit: with
many perimeters (one per customer), give it more room, e.g. `perimeter:4x1`.

A full-width perimeter ticker runs under the wall header, above the widgets. It scrolls
through a summary (impacted assets out of the total, vulnerabilities, critical, high,
exploited, highest score), then, for each impacted asset, everything its Perimeter page
card shows (criticality, counters, highest score) and its top 3 vulnerabilities with the
matching component, and finally the assets that are all clear. It and the `perimeter`
widget cover `wall.perimeterWindow`; turn it off with `wall.perimeterTicker: false`.
