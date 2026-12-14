# Contributing to Vigie

Thanks for helping! Vigie aims to stay **small, dependency-light and durable**.

## Development

```bash
make test        # go test -race ./...
make lint        # gofmt, go vet, JS syntax check
make demo        # run with fictional data on :8080
./vigie test-source <name> -config my.yaml   # debug a source without storing anything
```

Layout:

| Path | |
|---|---|
| `cmd/vigie` | CLI entry point |
| `internal/config` | configuration, built-in source catalog (`default.yaml`) |
| `internal/sources` | source types (NVD, KEV, EUVD, GHSA, RSS, scrape, JSON) and text analysis |
| `internal/match` | perimeter matching, versions, SBOM parsing, scoring, filters |
| `internal/engine` | scheduling, ingestion/fusion, enrichment, statistics, live hub |
| `internal/store` | SQLite storage and full-text search |
| `internal/notify` | notifiers |
| `internal/api` | HTTP API |
| `web/static` | UI — plain HTML/CSS/JS, no build step |
| `deploy/` | Helm chart and Kustomize manifests |

## Guidelines

* **New public source?** Prefer adding it to `internal/config/default.yaml` (no code).
  Disable it by default if it is noisy or regional. Make sure its terms of use allow
  automated polling, and keep intervals reasonable (≥ 15 minutes).
* **New source type?** Implement `sources.Source`, register it in `sources.New` and
  `config.validTypes`, add a fixture-based test (no network in tests).
* **No new runtime dependency** without discussion. The UI must keep working without a
  build step.
* Every behaviour change comes with a test. `go test -race ./...` must pass.
* Commits: imperative mood, explain the *why*.
