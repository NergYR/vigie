# Security policy

Please report vulnerabilities **privately** through
[GitHub Security Advisories](https://github.com/NergYR/vigie/security/advisories/new)
rather than public issues. You will get an answer within a few days.

Supported versions: the latest release.

## Hardening notes

* Set `server.auth.adminToken` (the Helm chart generates one) and, if the board must not
  be public, `server.auth.readToken`.
* Run behind TLS (ingress / reverse proxy).
* The container runs as non-root, read-only root filesystem, no capabilities.
* Vigie fetches third-party content: every page and feed is parsed as untrusted input,
  size-limited, and rendered as text (never as HTML) in the UI.
