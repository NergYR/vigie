# HTTP API

All endpoints return JSON. When `server.auth.readToken` is set, read endpoints require
`Authorization: Bearer <token>` (or `?token=`). Endpoints marked **admin** require
`server.auth.adminToken` (or a request from localhost when no admin token is set).

## Vulnerabilities

### `GET /api/v1/vulns`

| Parameter | Description |
|---|---|
| `q` | Full-text search (ID, aliases, title, summary, products, tags). A CVE id jumps to that record. |
| `since` | Activity window: `24h`, `7d`, `2w`, or RFC 3339. Activity = first seen **or** escalated. |
| `new=1` | With `since`: only items first seen in the window. |
| `severity` | Comma-separated list: `critical,high`. |
| `minSeverity` | `critical`, `high`, `medium`, `low`. |
| `vendor` | Vendor or product name. |
| `source` | Source name. |
| `asset` | Asset name. |
| `matched=1` | Only items touching your perimeter. |
| `kev=1`, `exploited=1` | CISA KEV / exploited in the wild only. |
| `hideAcked=1` | Hide items marked as handled. |
| `minScore`, `minEpss` | Numeric thresholds. |
| `sort` | `score` (default), `recent`, `published`, `cvss`, `epss`, `severity`. |
| `limit`, `offset` | Pagination (max 1000). |

Response: `{"total": 42, "limit": 100, "offset": 0, "items": [Vuln…]}`

```json
{
  "id": "CVE-2026-0042",
  "aliases": ["GHSA-xxxx-xxxx-xxxx", "EUVD-2026-1234"],
  "title": "Docker Engine Authorization Bypass",
  "summary": "…",
  "severity": "critical",
  "cvss": 9.1, "cvssVector": "CVSS:3.1/…",
  "epss": 0.42, "epssPercentile": 0.97,
  "kev": true, "exploited": true,
  "products": [{"vendor": "docker", "product": "engine", "versions": "< 28.0.2", "cpe": "cpe:2.3:a:docker:engine:*:…"}],
  "references": ["https://…"],
  "sources": [
    {"source": "docker-security", "url": "https://…", "seenAt": "2026-01-10T08:12:00Z"},
    {"source": "nvd", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-0042", "seenAt": "2026-01-10T14:40:00Z"}
  ],
  "matches": [{"asset": "EndoriumFort", "component": "docker", "reason": "product docker/docker (version 27.5.0 affected)"}],
  "score": 93.5,
  "published": "2026-01-10T13:15:00Z",
  "firstSeen": "2026-01-10T08:12:00Z",
  "signalAt": "2026-01-11T09:00:00Z",
  "tags": ["CWE-863", "kev", "via:docker-security"],
  "acked": false
}
```

### `GET /api/v1/vulns/{id}`

By ID or alias (case-insensitive). `404` if unknown.

### `POST /api/v1/vulns/{id}/ack` — admin

Body: `{"acked": true, "note": "patched on prod"}`. Acknowledged items are hidden from wall
screens and can be hidden from lists with `hideAcked=1`.

## Statistics

### `GET /api/v1/stats?window=72h`

Counters by severity, KEV, exploited, perimeter matches, top vendors, items per source,
**first reporter per source** (`firstReport`), exposure per asset (`assets[].status`:
`ok`, `watch`, `warning`, `alert`) and an hourly/daily timeline.

## Sources

* `GET /api/v1/sources` — configuration and runtime state (`health`: `ok`, `error`,
  `stale`, `idle`, `disabled`; last run, duration, items, last error).
* `POST /api/v1/sources/{name}/run` — **admin**, fetch now (`202`; `409` if already running).

## Assets

* `GET /api/v1/assets` — effective assets (configuration + SBOMs).
* `POST /api/v1/assets/{name}/sbom` — **admin**, body: CycloneDX or SPDX JSON. Creates the
  asset if it does not exist in the configuration. The database is re-correlated in the
  background.

## Notifiers

* `GET /api/v1/notifiers` — names, types and filters (no URLs or tokens).
* `POST /api/v1/notifiers/{name}/test` — **admin**, sends a sample message.

## Live stream

`GET /api/v1/stream` — Server-Sent Events:

| Event | Data |
|---|---|
| `hello` | `{"version": "…"}` on connect |
| `new` | `{"kind": "new", "vuln": Vuln}` — new item (first seen < 48 h) |
| `escalated` | `{"kind": "escalated", "vuln": Vuln}` — became KEV/exploited/matched/… |
| `ack` | an item was acknowledged |
| `source` | `{"data": {"name", "running", "new", "error"}}` |
| `reload` | configuration reloaded / assets re-correlated |

```bash
curl -N https://vigie.example.org/api/v1/stream
```

## Exports

* `GET /feed.atom?<same filters as /vulns>` — Atom feed of any view (e.g.
  `/feed.atom?matched=1&minSeverity=high`) to plug Vigie into a feed reader, a chat bot,
  or another Vigie.
* `GET /api/v1/export.csv?<filters>` — CSV export (formula injection neutralised).

## Misc

* `GET /api/v1/ui` — UI configuration, version, whether the caller is admin.
* `POST /api/v1/reload` — **admin**, reload the configuration file.
* `GET /healthz`, `GET /readyz`, `GET /metrics`.
