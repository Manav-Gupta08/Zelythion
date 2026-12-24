# Zelythion

> An extensible, evidence-driven web application security scanner built in Python.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://python.org)
[![CI](https://github.com/Manav-Gupta08/Zelythion/actions/workflows/ci.yml/badge.svg)](https://github.com/Manav-Gupta08/Zelythion/actions/workflows/ci.yml)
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
findings — not vague alerts. Every finding includes what was observed, where, why it
matters, and how to fix it.

- **What it is:** A CLI security scanner with 20 passive checks, real evidence, and honest confidence levels.
- **What it is not:** A replacement for manual penetration testing, source-code review, or established commercial security scanners.

---

## Features

- **Bounded HTTP Engine**:
  - Certificate verification for every HTTPS request.
  - Limits on requests, pages, scan time, request rate, and concurrency.
  - Responses streamed with a 5 MB cap on decompressed data, which stops compression bombs.
  - Time limits on complete response bodies, not only on each read, so slow servers cannot stall a scan.

- **Strict Target Scope & Anti-SSRF**:
  - Only `https` and `http` URLs on the target's own hostname and port.
  - Loopback, private, link-local, reserved, and cloud metadata addresses are blocked, in every notation the operating system accepts.
  - Hostnames are resolved once, and connections go to the validated address, which prevents DNS rebinding.
  - Every redirect is validated before it is followed.
  - `--lab-mode` allows local test environments.

- **Passive Same-Host Crawler**:
  - Breadth-first link discovery with configurable depth and page limits.
  - Concurrent requests with results in a stable order.
  - Never submits forms.

- **Scanning Behind a Login**:
  - Uses the session cookie or token of an account that you are logged in with. The scanner never submits login forms.
  - Credentials go only to the target, never over plain HTTP for HTTPS targets, and are removed from reports even if the site repeats them.
  - Links that look like "log out" or "delete" are not followed.
  - A scan whose login is not accepted never counts as a pass.

- **Pages Built with JavaScript** (optional, `--render`):
  - Runs the scripts of each page in a headless browser and scans the links and resources they add.
  - Everything a page requests goes through the bounded HTTP engine, so scope, limits, and login rules still apply. The browser has no network access of its own.

- **Secret Redaction**:
  - Cookie values, credentials in headers, tokens in URLs, and private keys are removed when a finding is created, before any report exists.

- **Security Checks (20)**:
  - **Security Headers (OWASP A02:2025, HDR-004 A04:2025)**:
    - `HDR-001`: Missing Content-Security-Policy
    - `HDR-002`: Missing X-Content-Type-Options
    - `HDR-003`: Missing X-Frame-Options / frame-ancestors
    - `HDR-004`: Missing Strict-Transport-Security (HSTS)
    - `HDR-005`: Missing Referrer-Policy, or one that exposes full URLs
    - `HDR-006`: Missing or invalid Permissions-Policy
    - `HDR-007`: Server software version disclosure via Server header
    - `HDR-008`: Content-Security-Policy that does not stop injected scripts
  - **Cookie Security (OWASP A02:2025)**:
    - `CKI-001`: Cookie missing Secure flag
    - `CKI-002`: Cookie missing HttpOnly flag
    - `CKI-003`: Cookie missing or weak SameSite attribute
  - **Transport & Cryptography (OWASP A04:2025)**:
    - `TLS-001`: Target accessible over plain unencrypted HTTP
    - `TLS-002`: HTTP URL without automatic HTTPS redirect
    - `TLS-003`: Sensitive path (login, account, admin, checkout) served over plain HTTP
    - `TLS-004`: TLS certificate expires within 14 days
  - **Information Disclosure (OWASP A02:2025, DSC-004 A04:2025)**:
    - `DSC-001`: Directory listing exposed
    - `DSC-002`: Verbose error page / stack trace disclosure (Django, Rails, PHP, Flask, SQL)
    - `DSC-003`: Technology disclosure headers (`X-Powered-By`, `X-AspNet-Version`, etc.)
    - `DSC-004`: Mixed content on HTTPS page (HTTP resources referenced over plain HTTP)
  - **Integrity (OWASP A08:2025)**:
    - `SRI-001`: Third-party script or stylesheet without an integrity hash

- **Reporting**:
  - **Merged findings**: an issue that affects 40 pages is one finding that lists 40 URLs.
  - **JSON**: versioned, machine-readable schema, sorted by severity.
  - **HTML**: a single file with no scripts and no external resources, protected by strict escaping and a Content-Security-Policy.
  - **SARIF**: for GitHub code scanning and other services that collect findings.
  - **Terminal**: a summary that goes well with any of the above.

### Not Implemented Yet

- **Active checks** (`INJ-001`, `INJ-002`, `AUTH-001`). The `active` profile is accepted, but it runs the same passive checks and says so in the report.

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

To scan [pages built with JavaScript](#pages-built-with-javascript), install the browser extra
and a headless browser (`.[dev]` already includes the extra):

```bash
pip install -e ".[browser]"
playwright install --only-shell chromium
```

The second command is not needed if Google Chrome or Microsoft Edge is installed.

---

## Quick Start

```bash
# 1. View all available checks and their implementation status
zelythion checks list

# 2. Run a passive scan against an authorized target
zelythion scan https://authorized-target.example

# 3. Write a standalone HTML report (the format follows from the file extension)
zelythion scan https://authorized-target.example --output report.html

# 4. Pipe a JSON report into another tool
zelythion scan https://authorized-target.example --yes --format json | jq '.findings[].title'

# 5. Non-interactive CI scan with custom crawl limits
zelythion scan https://authorized-target.example --yes --depth 3 --max-pages 100 --output report.json

# 6. Scan an application running on your own machine
zelythion scan http://localhost:3000 --lab-mode

# 7. Scan the pages behind a login, without the admin area
zelythion scan https://authorized-target.example/account --auth-header @login.txt --exclude /admin

# 8. Scan a site that is built with JavaScript
zelythion scan https://authorized-target.example --render

# 9. Fail only on findings that an earlier scan did not have
zelythion scan https://authorized-target.example --baseline baseline.json --output report.json
```

### Comparing With an Earlier Scan

With `--baseline`, the report marks each finding as new or known and lists the ones that are no
longer found. Only new findings affect the exit code, so a pipeline does not fail on problems that
you already track. The baseline is a JSON report of the same site.

A finding is known only if the baseline has it on every page that it affects, with at least the
same severity. A known problem that spreads to another page therefore counts as new, and `new_urls`
in the JSON report says where. Use the same options for both scans. To accept the current findings,
keep the new report as the next baseline.

### Scanning Behind a Login

Log in with a browser, copy the session cookie from its developer tools, and save it as a
header in a file that only you can read:

```
Cookie: session=...
```

`--auth-header 'Cookie: session=...'` works too, but leaves the session in your shell history.
API tokens work the same way, for example as `Authorization: Bearer ...`.

- Use a **test account with few permissions**. The scanner sends only `GET` requests and skips
  links that look like they change something, but it recognises them by name and can miss some.
  Use `--exclude` for areas that must not be touched.
- Start from a page that requires the login. The scanner can then tell whether the session is
  valid. If it is not, the scan is reported as failed and exits with `11`, or with `1` or `2`
  if the pages it could reach have serious findings.

### Pages Built with JavaScript

Many sites send an almost empty page and build its content with scripts. Without `--render`, the
scanner sees only the empty page. With it, each page is opened in a headless browser, and the
links and resources that its scripts add are scanned too.

- It is slower and sends more requests, because pages also load their scripts and data. The
  default request limit is higher for this reason.
- Only `GET` requests to the target's own host are sent. A page that loads its content from
  another host, such as `api.example.com`, or with `POST` requests, stays incomplete. The report
  says how many requests were blocked or failed.
- The scanner does not click or type. Views that differ only after a `#` in the URL count as one
  page.
- `--auth-header` works as usual, but scripts cannot see the login. Sites that keep it in the
  browser's local storage, check it in `document.cookie`, or send it in headers of their own are
  not supported, and may be reported as a failed login.
- A page that is still loading after `--timeout` seconds is scanned as it is, and the report says
  so. Time spent waiting for the rate limit does not count.

**Ubuntu 23.10 and later** block the sandbox of browsers that were not installed as a system
package. Install Google Chrome, or allow it for all programs until the next restart with
`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`. The scanner never runs a browser
without its sandbox, so `--render` does not work as root either.

---

## CLI Reference

```
Usage: zelythion scan [OPTIONS] <URL>

Arguments:
  URL                            Target URL (must be an authorized target)

Options:
  -p, --profile [passive|active] Scan profile                       (default: passive)
  -f, --format  [text|json|html|sarif]
                                 Report format     (default: from --output, else text)
  -o, --output  PATH             Write the report to this file
  --baseline    FILE             JSON report of an earlier scan. Findings that it already has
                                 do not affect the exit code
  --depth       INTEGER          Maximum crawl depth (0-10)         (default: 2)
  --timeout     FLOAT            Request timeout in seconds (1-120) (default: 10)
  --max-pages   INTEGER          Maximum pages to crawl (1-500)     (default: 50)
  --max-requests INTEGER         Maximum HTTP requests, including redirects (1-2000)
                                 (default: 200, or twice --max-pages if higher;
                                 with --render 500, or ten times --max-pages,
                                 up to 2000)
  --max-duration FLOAT           Maximum scan time in seconds       (default: 300)
  --rate        FLOAT            Maximum requests per second        (default: 5)
  --auth-header HEADER           Header of a logged-in session, or @FILE to read it from a
                                 file (repeatable)
  --exclude     PATH             Path that must not be requested, such as /admin or
                                 '/reports/*' (repeatable)
  --render                       Run the scripts of each page in a headless browser
                                 (needs Playwright)
  --lab-mode                     Allow loopback and private network targets
  --insecure                     Skip certificate verification (requires --lab-mode)
  -v, --verbose                  Show scan settings and progress details
  -y, --yes                      Skip the authorization confirmation prompt
  --help                         Show this message and exit

Other commands:
  zelythion checks list          List all security checks and statuses
  zelythion --version            Display version information
```

Reports go to stdout, and prompts, progress, and warnings go to stderr, so output can be
piped or redirected safely.

### CI/CD Exit Codes
Zelythion sets deterministic exit codes for automated build pipelines:
- `0`: Scan completed with no Critical or High severity findings.
- `1`: The worst finding has High severity.
- `2`: The worst finding has Critical severity. (Mistyped options also exit with `2`.)
- `10`: The target or configuration was rejected, or authorization was not confirmed.
- `11`: The scan failed or stopped early, the login was not accepted, or the report could not be written.

With `--baseline`, only new findings count for `1` and `2`.

---

## Architecture

```
src/zelythion/
├── __init__.py           # Package version and authorization notice
├── __main__.py           # Entry point for `python -m zelythion`
├── cli.py                # Commands, output, and exit codes
├── config.py             # Validated scan configuration and limits
├── orchestrator.py       # Runs a scan: crawl -> checks -> ScanResult
├── crawler.py            # Same-host breadth-first crawler
├── http_client.py        # Bounded HTTP client (limits, redirects, redaction)
├── transport.py          # Address validation and pinning at connection time
├── auth.py               # Login headers: where they are sent, and removing them from output
├── scope.py              # URL validation, SSRF rules, scope allowlist
├── browser.py            # Runs the scripts of pages in a headless browser (optional)
├── page.py               # HTML parsing
├── baseline.py           # Comparison with an earlier scan
├── models.py             # Finding, Evidence, ScanResult, and enumerations
├── errors.py             # Exception hierarchy
├── checks/
│   ├── base.py           # BaseCheck interface
│   ├── headers.py        # HDR-001 - HDR-007 (security headers)
│   ├── csp.py            # HDR-008 (quality of the Content-Security-Policy)
│   ├── cookies.py        # CKI-001 - CKI-003 (cookie attributes)
│   ├── tls.py            # TLS-001 - TLS-004 (transport and certificates)
│   ├── disclosure.py     # DSC-001 - DSC-004 (information disclosure)
│   └── integrity.py      # SRI-001 (subresource integrity)
├── reporting/
│   ├── json_report.py    # JSON report generator
│   └── html_report.py    # Standalone HTML report generator
└── utils/
    └── __init__.py       # Redaction rules
```

For detailed architectural design decisions, see [docs/architecture.md](docs/architecture.md).

---

## Security Documentation

- **[Security Model](docs/security-model.md)**: Details authorization gates, SSRF prevention, scope enforcement, and resource bounds.
- **[Threat Model](docs/threat-model.md)**: Documents 9 threat scenarios, attack vectors, and implemented mitigations.
- **[OWASP Coverage Matrix](docs/owasp-coverage.md)**: Maps all 20 checks to OWASP Top 10:2025 and CWE taxonomies with documented limitations.
- **[Testing Guide](docs/testing.md)**: Instructions for running unit tests, test coverage, and regression test suites.
- **[Deployment Guide](docs/deployment.md)**: Hardened Docker setup, Kubernetes considerations, and CI/CD integration.
- **[Vulnerability Disclosure](SECURITY.md)**: Responsible disclosure policy and reporting contacts.

---

## Development

```bash
# Run all tests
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

# Run a scan and save the HTML report
docker run --rm zelythion:latest scan https://authorized-target.example \
    --yes --format html > report.html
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
