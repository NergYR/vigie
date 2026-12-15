# Changelog

All notable changes to Vigie. Versions follow [Semantic Versioning](https://semver.org/).

## [0.1.3] - 2026-12-15

### Fixed
- Perimeters changed while Vigie was stopped (for example a `helm upgrade` with a new
  assets file) are now applied to the vulnerabilities already stored, at startup.
  Before, only hot reloads re-evaluated them, so stored items kept their old matches.

### Changed
- Wall perimeter widget built for many perimeters (e.g. one per customer from GLPI):
  impacted perimeters first, one line each with compact badges (critical, high,
  exploited); the others grouped in a single "✓ N RAS" line; pages rotate when they
  don't fit; a single message when nothing is impacted.

## [0.1.2] - 2026-12-15

### Added
- `vigie glpi`: build perimeters from a GLPI inventory export, one per entity
  (customer) and one component per product and version, with mapping rules for the
  main network, security and server products (extensible with `-rules`). `vigie glpi
  anonymize` and `restore` let an export be shared without disclosing customers. See
  docs/glpi.md.

### Changed
- Wall: time windows are shown in words in the interface language ("Périmètre · 30 jours",
  "Perimeter · 30 days") instead of the raw config value ("30D").

## [0.1.1] - 2026-12-15

### Added
- Wall: full-width **perimeter ticker** under the header, scrolling through what each
  Perimeter page card shows: a perimeter summary (impacted assets, vulnerabilities,
  critical, high, exploited, highest score), then per impacted asset its counters,
  highest score and top 3 vulnerabilities with the matching component, then the assets
  that are all clear. Turn it off with `ui.wall.perimeterTicker: false`.
- `ui.wall.perimeterWindow` (default `30d`): time window of the perimeter ticker and of
  the `perimeter` widget, the same as the Perimeter page. Invalid values are rejected by
  `vigie config check`.

### Fixed
- Matching: a "not affected" version verdict from structured data (NVD CPE or version
  ranges) is now authoritative. Keywords and the free-text fallback no longer light an
  asset up when its deployed version is known to be unaffected (e.g. FortiOS 7.6.8 and a
  flaw fixed in 7.6.4).
- SBOM upload: a clear error when the file is the assets YAML (it belongs in the
  configuration) or is not a JSON SBOM, instead of a raw JSON parser error.
- Release workflow: the Helm chart is pushed to a lowercase OCI reference (GHCR rejects
  uppercase owners).

### Changed
- The `perimeter` wall widget now counts over `ui.wall.perimeterWindow` (30 days by
  default) instead of `ui.wall.hoursWindow`, so its tiles match the Perimeter page.
- Wall grid uses dense placement: custom widget sizes no longer leave holes.

## [0.1.0] - 2026-12-15

First release.
