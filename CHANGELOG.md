# Changelog

All notable changes to Zelythion are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Zelythion uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.8.0] — 2026-12-25

### Added

- `SEC-001` also searches the script files that pages load from the scanned host, up to the first
  5 million characters. They are loaded after the pages, within the same limits, so scans send more
  requests and take longer. `--exclude "*.js"` leaves out those that end in `.js`, but `--render`
  then cannot run them either. Reports state how many files were not searched, and why.

### Fixed

- Relative links of pages whose `<base>` is not an HTTP address, such as `data:`, were not followed.
  Browsers ignore such a `<base>`.

---

## [0.7.0] — 2026-12-25

### Added

- `CCH-001`: session cookies in responses that shared caches may store and send to other visitors.

---

## [0.6.0] — 2026-12-25

### Added

- `SEC-001`: private keys, and access tokens of well-known services, in pages. Reports name the kind
  of secret, but never contain it. Such tokens are now also removed from all other evidence.

### Fixed

- Secrets in the path of a URL were not removed from the log of `--verbose`.
- A token that was cut off in evidence, or in an error message about a long URL, was no longer
  recognised and removed. Long evidence of `DSC-002` can count as new once with `--baseline`,
  because it is no longer cut off.
- A token with a control character inside was put back together in reports instead of removed.
- Private keys in URLs, PGP keys, passwords in JSON, and `Basic` credentials are removed too, and
  tokens in the target when a scan starts.

---

## [0.5.0] — 2026-12-25

### Added

- `LIB-001`: JavaScript libraries with known vulnerabilities, such as old versions of jQuery.
- `COR-001`: CORS headers that let untrusted origins read the data of logged-in users.

### Fixed

- `DSC-002` leaves out the text before a stack trace. It could differ on every request, so that
  `--baseline` reported a known error page as new.
- `DSC-002` recognises .NET stack traces without file names.

---

## [0.4.0] — 2026-12-25

### Added

- `FRM-001`: forms that send a password in the URL, or unencrypted from an HTTPS page.
- Settings files, with `--config`. They do not accept credentials, or the options that confirm
  authorization or lower a protection.
- SARIF reports, with `--format sarif` or an output file that ends in `.sarif`, for GitHub code
  scanning and similar services.
- `--baseline` compares a scan with the JSON report of an earlier one. Reports mark findings as new
  or known and list those that are no longer found. Only new findings affect the exit code.
- JSON reports contain `baseline`, and `is_new` and `new_urls` for each finding. The schema version
  is now 1.4.

### Fixed

- `DSC-002` recognises stack traces of Go, Ruby, .NET, Kotlin, Scala, TypeScript, and newer Java
  versions, errors of Laravel and PostgreSQL, Java stack traces in JSON, and `application/problem+json`
  responses.
- `DSC-001` recognises the directory listings of Python, Tomcat, Jetty, Express, and IIS.
- Cookie names are cleaned of secrets and control characters in the expected value of a finding too.

---

## [0.3.0] — 2026-12-24

### Added

- Scanning of pages that are built with JavaScript, with `--render`. Scripts run in a headless
  browser that has no network access of its own: what a page requests is sent by the scanner,
  within the scan scope and limits. Needs the optional `browser` extra.
- JSON reports contain `rendered`. The schema version is now 1.3.
- `HDR-008`: Content-Security-Policy that does not stop injected scripts.

### Fixed

- `HDR-003` no longer accepts `frame-ancestors *` as protection against clickjacking.
- Links with parameters such as `&section=`, `&region=`, or `&copy=` were read as `§ion=`,
  `®ion=`, and `©=`, so the scanner requested the wrong URL.
- Ctrl+C no longer waits for a server that does not answer. Previously, the scan could take up to
  `--timeout` seconds to stop.
- `DSC-004` also looks at `srcset` and `poster` attributes.
- Header checks read values the way browsers do:
  - `HDR-002` reports values such as `nosniff; x`, which browsers ignore.
  - `HDR-005` reports `unsafe-url`, `no-referrer-when-downgrade`, and invalid values, and
    accepts policies in `<meta>` tags.
  - `HDR-006` reports headers with invalid syntax, such as `camera 'none'`.
  - `DSC-004` accepts `upgrade-insecure-requests` in `<meta>` tags.

---

## [0.2.0] — 2026-12-24

### Security

- Hostnames are resolved once per scan, and connections go to the validated address. This
  blocks names that point to private addresses, and DNS rebinding.
- Private addresses written in decimal, octal, hexadecimal, or shortened form
  (`http://2130706433/`), or embedded in IPv6, are now blocked. So are `*.localhost`,
  URLs with embedded credentials, and further cloud metadata endpoints.
- Secrets in URLs, headers, and text are redacted when a finding is created. Previously,
  tokens in URLs could reach JSON reports and error messages.
- The response size limit applies while downloading. Previously, the whole response was
  held in memory first.
- `timeout` now limits the time taken to read a whole response body, so a server can no
  longer stall a scan by sending data slowly.
- The scan scope includes the port. A scan of `example.com:8443` no longer follows links to
  other ports on the same host.
- Text from the target can no longer inject terminal formatting or control characters.
- HTML reports include a Content-Security-Policy.

### Added

- Scanning behind a login with `--auth-header`. Credentials are sent only to the target,
  removed from everything it returns, and never sent over plain HTTP for HTTPS targets. A
  login that the target does not accept fails the scan.
- `--exclude` for paths that must not be requested.
- `TLS-004`: TLS certificate expires within 14 days.
- `SRI-001`: Third-party script or stylesheet without an integrity hash.
- HTTPS targets are also checked for content served over plain HTTP on port 80.
- `--lab-mode` for loopback and private network targets, and `--insecure` for self-signed
  certificates in lab mode.
- `--max-requests`, `--max-duration`, and `--rate` options.
- `python -m zelythion`.
- JSON reports contain `status`, `authenticated`, and, for each finding, `additional_urls`.
  The schema version is now 1.2.
- Reports state when a crawl stopped at one of its limits.
- **Passive Same-Origin Crawler (`crawler.py`)**:
  - Breadth-First Search (BFS) discovery of same-origin links.
  - Configurable crawl depth (`--depth`, 0–10) and page budgets (`--max-pages`, 1–500).
  - Robust URL normalization, deduplication, and fragment stripping.
  - Safe error callbacks and non-HTML response filtering.
- **Transport Security Checks (`checks/tls.py`)**:
  - `TLS-001`: Target accessible over plain unencrypted HTTP.
  - `TLS-002`: HTTP URL without automatic HTTPS redirect.
  - `TLS-003`: Sensitive path (login, admin, checkout, account) served over plain HTTP.
- **Information Disclosure Checks (`checks/disclosure.py`)**:
  - `DSC-001`: Directory listing exposed (Apache, Nginx, IIS indexes).
  - `DSC-002`: Verbose error page / stack trace disclosure (Django, Rails, PHP, Flask, SQL error patterns).
  - `DSC-003`: Technology disclosure headers (`X-Powered-By`, `X-AspNet-Version`, `X-Generator`, etc.).
  - `DSC-004`: Mixed content on HTTPS page (HTTP script, stylesheet, image, form references).
- **Standalone HTML Report Generator (`reporting/html_report.py`)**:
  - Professional, responsive report template with severity badges and summary statistics.
  - Strict HTML escaping on all untrusted target data to prevent XSS.
  - Zero external CDN dependencies — embedded styling and SVG assets.
  - Metadata headers with `noindex, nofollow` to prevent search engine indexing.
- **CLI Enhancements (`cli.py`)**:
  - Support for `--format html` and direct file export via `--output`.
  - Added `--depth` and `--max-pages` flags for crawler boundary control.
  - `checks list` shows every registered check.
  - Progress spinners and execution summary with page counts and timeout notifications.
- **CI/CD Automation (`.github/workflows/ci.yml`)**:
  - Multi-job GitHub Actions pipeline: Ruff lint and format, Mypy strict type checking,
    pytest coverage across Python 3.11 and 3.12, package build verification,
    `pip-audit` dependency check, and `detect-secrets` scanning.
- **Containerization (`docker/`)**:
  - Hardened multi-stage Dockerfile running as non-root user `zelythion` (UID 10001).
  - `docker-compose.yml` for isolated container execution with volume mounts.
- **Security & Engineering Documentation (`docs/`)**:
  - `docs/threat-model.md`: Detailed analysis of 8 threat scenarios and mitigations.
  - `docs/security-model.md`: In-depth specification of authorization, anti-SSRF, scope validation, and redaction.
  - `docs/owasp-coverage.md`: Mapping of all checks to OWASP Top 10:2025 and CWE taxonomies with documented limitations.
  - `docs/testing.md`: Quality assurance guide and security regression testing instructions.
  - `docs/deployment.md`: Production deployment, container hardening, and CI/CD integration guidelines.
- **Tests**:
  - Unit tests for every module, and integration tests against local HTTP and HTTPS servers.
  - Branch coverage of at least 95% is enforced.

### Changed

- Findings that differ only in their URL are merged into one finding that lists every
  affected URL.
- Pages are fetched concurrently, up to `max_concurrency`, within the rate limit.
- Reports go to stdout and all other output to stderr. `--output` infers the format from the
  file extension, and also prints a summary.
- Exit codes match the documentation: 0, 1, 2, 10, and 11. An incomplete scan without serious
  findings exits with 11 instead of 0.
- Proxy environment variables are ignored, because a proxy would bypass address validation.
- `--profile active` states that no active checks exist yet.
- `HDR-005` maps to CWE-200 instead of CWE-116.
- Requires Pydantic 2.10 and Typer 0.16 or later.
- CI fails on vulnerable dependencies and on new secrets, and type checks the tests.

### Fixed

- Cookie checks never reported anything in real scans, because cookies were redacted before
  the checks could read them.
- The rate limiter allowed about twice the configured rate.
- The scan time limit was not enforced while pages failed to load.
- `--timeout` values below 5 seconds, and markup characters in URLs, crashed the CLI.
- JSON written to the terminal could contain line breaks and lose text in square brackets.
- Reports could not be redirected on systems with a non-UTF-8 console, such as Windows.
- Plain links to `http://` pages were reported as mixed content.
- `TLS-003` matched parts of words, such as `auth` in `/authors`.
- A target that failed validation raised an exception instead of returning a failed scan.
- Relative links are resolved against the final URL after redirects, and against `<base>`.

### Removed

- The unused `beautifulsoup4` dependency.

---

## 0.1.0 — 2026-10-10

### Added

- Initial project structure with `src/`-based layout.
- `pyproject.toml` with Hatchling build backend and pinned dependency ranges.
- MIT License.
- `ScopeValidator` with SSRF protection, private IP blocking (RFC 1918, loopback,
  link-local, multicast, reserved), cloud metadata endpoint blocking, URL normalization,
  and configurable allowlists.
- `ScanConfig` Pydantic model with strict resource limits (depth, pages, requests,
  timeout, concurrency, duration, response size, rate).
- `Finding` model with stable `check_id` format enforcement, severity, confidence,
  OWASP 2025 mapping, CWE identifiers, evidence, remediation guidance, and UTC timestamps.
- `ScanResult` model with grouping and summary-count helpers.
- `Evidence` and `HttpEvidence` models for structured, sanitized scan evidence.
- Bounded HTTP client (`http_client.py`) with TLS enforcement, timeouts, response-size cap,
  rate limiting, and request-budget enforcement.
- Redaction utilities (`utils/`) for query params, headers, and body excerpts.
- 10 passive security checks (`HDR-001`–`HDR-007`, `CKI-001`–`CKI-003`).
- JSON report generation (`reporting/json_report.py`).
- Typer CLI entry point with `scan` and `checks list` subcommands.
- Initial unit tests and documentation.

[Unreleased]: https://github.com/Manav-Gupta08/zelythion/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.8.0
[0.7.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.7.0
[0.6.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.6.0
[0.5.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.5.0
[0.4.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.4.0
[0.3.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.3.0
[0.2.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.2.0
