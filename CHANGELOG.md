# Changelog

All notable changes to Zelythion are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Zelythion uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added

- **Passive Same-Origin Crawler (`crawler.py`)**:
  - Breadth-First Search (BFS) discovery of same-origin links and form action targets.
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
  - Expanded `checks list` catalog displaying all 17 active checks.
  - Progress spinners and execution summary with page counts and timeout notifications.
- **CI/CD Automation (`.github/workflows/ci.yml`)**:
  - Multi-job GitHub Actions pipeline: Ruff lint and format, Mypy strict type checking,
    pytest coverage across Python 3.11 and 3.12, package build verification,
    `pip-audit` dependency check, and `detect-secrets` scanning.
- **Containerization (`docker/`)**:
  - Hardened multi-stage Dockerfile running as non-root user `zelythion` (UID 10001).
  - `docker-compose.yml` for isolated container execution with volume mounts.
- **Security & Engineering Documentation (`docs/`)**:
  - `docs/threat-model.md`: Detailed analysis of 7 threat scenarios and mitigations.
  - `docs/security-model.md`: In-depth specification of authorization, anti-SSRF, scope validation, and redaction.
  - `docs/owasp-coverage.md`: Mapping of all checks to OWASP Top 10:2025 and CWE taxonomies with documented limitations.
  - `docs/testing.md`: Quality assurance guide and security regression testing instructions.
  - `docs/deployment.md`: Production deployment, container hardening, and CI/CD integration guidelines.
- **283 Passing Unit & Integration Tests**:
  - Zero live network dependencies, fully isolated via mock transports.
  - Code coverage maintained above the 70% threshold (76%+).

---

## [0.1.0] — 2026-10-10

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

[Unreleased]: https://github.com/Manav-Gupta08/zelythion/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Manav-Gupta08/zelythion/releases/tag/v0.1.0
