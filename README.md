# Zelythion

> An extensible, evidence-driven web application security scanner built in Python.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://python.org)
[![Tests](https://img.shields.io/badge/tests-283%20passing-brightgreen.svg)](#testing)
[![Code Style: Ruff](https://img.shields.io/badge/code%20style-ruff-000000.svg)](https://github.com/astral-sh/ruff)
[![Type Checked: Mypy Strict](https://img.shields.io/badge/mypy-strict-blue.svg)](https://mypy.readthedocs.io/)

---

## ⚠️ Authorization Notice

Zelythion is designed **exclusively for authorized security testing**.

You must have explicit written permission from the system owner before scanning any target.
Unauthorized scanning may be illegal and unethical. This tool does **not** authorize you to
test any system.

---

## What is Zelythion?

Zelythion is a modular, evidence-driven web application security scanner that helps developers
and authorized security engineers identify and remediate security weaknesses through safe,
reproducible, and configurable security testing.

It is grounded in the **OWASP Top 10:2025** taxonomy and produces structured, evidence-backed
findings — not vague alerts. Every finding includes what was observed, why it matters,
how to reproduce it, and how to fix it.

- **What it is:** A production-grade CLI security scanner with 17 active checks, real evidence, and honest confidence levels.
- **What it is not:** A replacement for manual penetration testing, source-code review, or established commercial security scanners.

---

## Features

### Currently Implemented & Tested

- **Bounded HTTP Engine**:
  - TLS verification enabled by default.
  - Per-request and TCP connection timeouts.
  - Rate limiting (token-bucket) and concurrency control.
  - Response-size caps (2 MB default) and decompression bomb protection.
  - Redaction of `Authorization`, `Cookie`, `Set-Cookie`, and sensitive tokens at the wire boundary.

- **Strict Target Scope & Anti-SSRF**:
  - Allowed schemes restricted to `https` and `http`.
  - Automatic blocking of loopback (`127.0.0.0/8`, `::1`), private RFC 1918 blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`), and link-local ranges (`169.254.0.0/16`).
  - Cloud provider metadata endpoint blocking (AWS, GCP, Azure, Alibaba).
  - Hop-by-hop redirect validation ensuring out-of-scope destinations are blocked before request dispatch.

- **Passive Same-Origin Crawler**:
  - Breadth-First Search (BFS) discovery of same-origin links.
  - Configurable crawl depth (`--depth`, default: 2) and page budgets (`--max-pages`, default: 50).
  - Robust URL normalization, deduplication, and fragment stripping.
  - Safe error callbacks and graceful handling of non-HTML responses.

- **Security Checks (17 Implemented Checks)**:
  - **Security Headers (OWASP A02:2025)**:
    - `HDR-001`: Missing Content-Security-Policy
    - `HDR-002`: Missing X-Content-Type-Options
    - `HDR-003`: Missing X-Frame-Options / frame-ancestors
    - `HDR-004`: Missing Strict-Transport-Security (HSTS)
    - `HDR-005`: Missing Referrer-Policy
    - `HDR-006`: Missing Permissions-Policy
    - `HDR-007`: Server software version disclosure via Server header
  - **Cookie Security (OWASP A02:2025)**:
    - `CKI-001`: Cookie missing Secure flag
    - `CKI-002`: Cookie missing HttpOnly flag
    - `CKI-003`: Cookie missing or weak SameSite attribute
  - **Transport & Cryptography (OWASP A04:2025)**:
    - `TLS-001`: Target accessible over plain unencrypted HTTP
    - `TLS-002`: HTTP URL without automatic HTTPS redirect
    - `TLS-003`: Sensitive path (login, account, admin, checkout) served over plain HTTP
  - **Information Disclosure (OWASP A02 / A04:2025)**:
    - `DSC-001`: Directory listing exposed
    - `DSC-002`: Verbose error page / stack trace disclosure (Django, Rails, PHP, Flask, SQL)
    - `DSC-003`: Technology disclosure headers (`X-Powered-By`, `X-AspNet-Version`, etc.)
    - `DSC-004`: Mixed content on HTTPS page (HTTP resources referenced over plain HTTP)

- **Reporting**:
  - **JSON Reports**: Deterministic, machine-readable schema with timestamps, duration, scan stats, and findings sorted by severity.
  - **Standalone HTML Reports**: Professional, responsive design with zero external CDN dependencies, embedded CSS/SVG, and strict HTML escaping to prevent XSS.

- **Testing & Quality Assurance**:
  - **283 passing unit tests** using `httpx.MockTransport` — zero live network requests.
  - Strict type checking with `mypy --strict`.
  - Ruff linting and formatting compliance.
  - Multi-version CI matrix (Python 3.11 & 3.12).
  - Hardened multi-stage Docker container with non-root user execution.

---

## Installation

**Requirements:** Python 3.11 or later.

```bash
# Clone the repository
git clone https://github.com/Manav-Gupta08/Zelythion.git
cd Zelythion

# Create virtual environment and activate
python3 -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate

# Install package in editable mode with development tooling
pip install -e ".[dev]"
```

Verify installation:
```bash
zelythion --version
zelythion --help
```

---

## Quick Start

```bash
# 1. View all available checks and their implementation status
zelythion checks list

# 2. Run a passive scan against an authorized target
zelythion scan https://authorized-target.example

# 3. Export report to standalone HTML file
zelythion scan https://authorized-target.example --format html --output report.html

# 4. Export report to structured JSON
zelythion scan https://authorized-target.example --format json --output report.json

# 5. Non-interactive CI scan with custom crawl limits
zelythion scan https://authorized-target.example --yes --depth 3 --max-pages 100 --format json
```

---

## CLI Reference

```
Usage: zelythion scan <URL> [OPTIONS]

Arguments:
  URL                           Target URL (must be an authorized target)

Options:
  -p, --profile [passive|active] Scan profile               (default: passive)
  -f, --format  [text|json|html] Report format              (default: text)
  -o, --output  PATH             File path to write report
  --depth       INTEGER          Maximum crawl depth (0-10) (default: 2)
  --timeout     FLOAT            Request timeout in seconds (default: 10.0)
  --max-pages   INTEGER          Maximum pages to crawl     (default: 50)
  -v, --verbose                  Enable verbose logging
  -y, --yes                      Skip authorization confirmation prompt
  --help                         Show this message and exit

Commands:
  zelythion checks list          List all security checks and statuses
  zelythion --version            Display version information
```

### CI/CD Exit Codes
Zelythion sets deterministic exit codes for automated build pipelines:
- `0`: Scan finished cleanly with no Critical or High severity findings.
- `1`: Scan completed with one or more High severity findings.
- `2`: Scan completed with one or more Critical severity findings.
- `10`: Target validation or configuration failure (e.g., SSRF destination).
- `11`: Scan execution failure or network error.

---

## Architecture

```
src/zelythion/
├── __init__.py           # Package version and authorization notice
├── cli.py                # Typer CLI entry point and formatting
├── config.py             # Pydantic-validated scan configuration & bounds
├── scope.py              # URL validation, SSRF filters, scope allowlist
├── errors.py             # Central exception hierarchy
├── http_client.py        # Bounded httpx wrapper (rate limits, redirects, redaction)
├── crawler.py            # Passive BFS same-origin crawler with deduplication
├── orchestrator.py       # Full scan coordinator (crawl -> checks -> ScanResult)
├── models.py             # Finding, Evidence, ScanResult, and Enums
├── checks/
│   ├── base.py           # BaseCheck abstract interface
│   ├── headers.py        # HDR-001 - HDR-007 (security headers)
│   ├── cookies.py        # CKI-001 - CKI-003 (cookie attributes)
│   ├── tls.py            # TLS-001 - TLS-003 (transport & HTTPS checks)
│   └── disclosure.py     # DSC-001 - DSC-004 (information disclosure)
├── reporting/
│   ├── json_report.py    # Structured JSON report generator
│   └── html_report.py    # Standalone HTML report generator (no CDN, XSS-safe)
└── utils/
    └── __init__.py       # Redaction utilities for tokens, query params, bodies
```

For detailed architectural design decisions, see [docs/architecture.md](docs/architecture.md).

---

## Security Documentation

- **[Security Model](docs/security-model.md)**: Details authorization gates, SSRF prevention, scope enforcement, and resource bounds.
- **[Threat Model](docs/threat-model.md)**: Documents 7 threat scenarios, attack vectors, and implemented mitigations.
- **[OWASP Coverage Matrix](docs/owasp-coverage.md)**: Maps all 17 checks to OWASP Top 10:2025 and CWE taxonomies with documented limitations.
- **[Testing Guide](docs/testing.md)**: Instructions for running unit tests, test coverage, and regression test suites.
- **[Deployment Guide](docs/deployment.md)**: Hardened Docker setup, Kubernetes considerations, and CI/CD integration.
- **[Vulnerability Disclosure](SECURITY.md)**: Responsible disclosure policy and reporting contacts.

---

## Development

```bash
# Run all unit tests
pytest

# Run tests with terminal coverage report
pytest --cov=zelythion --cov-report=term-missing

# Lint with Ruff
ruff check .

# Format verification with Ruff
ruff format --check .

# Type check with Mypy in strict mode
mypy src/ tests/

# Or run the complete automated check suite
./scripts/run_checks.sh
```

---

## Docker Execution

Run Zelythion inside an isolated, non-root container:

```bash
# Build the image
docker build -t zelythion:latest -f docker/Dockerfile .

# Run scan and save HTML report to local directory
docker run --rm -v "$(pwd)/reports:/app/reports" \
    zelythion:latest scan https://authorized-target.example \
    --yes --format html --output /app/reports/report.html
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines, coding standards, and pull request workflows.

---

## License

[MIT License](LICENSE)

---

## Author

**Manav Gupta**  
CyberSecurity Student | Software Developer | Backend Engineer
