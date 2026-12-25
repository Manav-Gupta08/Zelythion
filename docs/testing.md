# Testing and Quality Assurance Guide

## 1. Overview

A security scanner processes hostile input, so the tests focus on proving that its
safety controls cannot be bypassed.

- **No external network access.** Unit tests use `httpx.MockTransport`. Integration
  tests start their own servers on `127.0.0.1`, or open mock sites in a real browser.
- **Strict typing.** `mypy --strict` covers both the source and the tests.
- **Coverage.** Branch coverage must stay at or above 95% (`fail_under` in
  `pyproject.toml`).

---

## 2. Test Suite Organization

```
tests/
├── conftest.py                     # Shared fixtures
├── unit/
│   ├── test_scope.py               # Target validation, SSRF, address classification
│   ├── test_transport.py           # DNS resolution, address validation, and pinning
│   ├── test_config.py              # Configuration bounds
│   ├── test_models.py              # Findings, scan results, redaction by the models
│   ├── test_redaction.py           # Redaction rules for URLs, headers, and text
│   ├── test_http_client.py         # Limits, redirects, cookies, error handling
│   ├── test_auth.py                # Logins, credential handling, exclusions
│   ├── test_browser.py             # How the browser starts and fails
│   ├── test_page.py                # HTML parsing
│   ├── test_crawler.py             # Link discovery, budgets, ordering, concurrency
│   ├── test_baseline.py            # Comparison with an earlier scan
│   ├── test_settings.py            # Settings files
│   ├── test_sarif_report.py        # SARIF reports
│   ├── test_checks.py              # Header and cookie checks
│   ├── test_csp.py                 # Quality of the Content-Security-Policy
│   ├── test_forms.py               # Password forms
│   ├── test_libraries.py           # Vulnerable JavaScript libraries
│   ├── test_cors.py                # Cross-origin access
│   ├── test_caching.py             # Session cookies in shared caches
│   ├── test_scripts.py             # Search of script files, and its limits
│   ├── test_secrets.py             # Exposed secrets, and that reports leave them out
│   ├── test_tls_checks.py          # Transport and certificate checks
│   ├── test_disclosure_checks.py   # Disclosure, mixed content, and integrity checks
│   ├── test_orchestrator.py        # Whole scans against mock sites
│   ├── test_json_report.py         # JSON structure, sorting, redaction
│   ├── test_html_report.py         # HTML escaping and optional sections
│   └── test_cli.py                 # Options, output routing, exit codes
└── integration/
    ├── test_browser.py             # Page scripts in a real browser, and their isolation
    └── test_local_scan.py          # Real sockets, TLS, and the installed command
```

The TLS integration tests create a certificate with the `openssl` command and are
skipped where it is not installed.

The browser tests need Google Chrome, Microsoft Edge, or Playwright's own browser
(`playwright install --only-shell chromium`). Without one they are skipped, and coverage
falls below the required 95%. In CI, a missing browser is an error.

---

## 3. Running Tests

```bash
# Everything
pytest

# With a coverage report
pytest --cov=zelythion --cov-report=term-missing

# Unit tests only
pytest tests/unit

# One area
pytest tests/unit/test_scope.py tests/unit/test_transport.py
```

---

## 4. Linting, Formatting, and Type Checking

```bash
ruff check .            # Lint (add --fix to correct automatically)
ruff format .           # Format (add --check to verify only)
mypy src/ tests/        # Type check in strict mode

./scripts/run_checks.sh # All of the above, plus the tests with coverage
```

---

## 5. Security Regression Areas

| Area | Key test cases |
|------|----------------|
| **SSRF** | Loopback, private, link-local, and metadata addresses; decimal, octal, hexadecimal, and shortened IPv4; IPv4 inside IPv6; hostnames that resolve to unsafe addresses; addresses that change between lookups |
| **Redirects** | Redirects out of scope, to other ports, or to metadata endpoints; chains over the limit; malformed `Location` headers |
| **Login credentials** | Plain HTTP, redirects to other hosts, and a full scan of a site that repeats the credentials in several encodings |
| **Page scripts** | WebSocket, WebRTC, preconnect, and worker traffic; hostname lookups; requests that are not `GET` or not in scope; endless loops, reload loops, and polling |
| **Secret redaction** | Cookies, tokens in URLs, headers, and bodies; a full scan whose reports are searched for the planted secret |
| **Report injection** | Markup in titles, URLs, headers, and evidence; `javascript:` links; terminal control characters |
| **Resource limits** | Oversized and compressed responses, slow responses, link farms, and scan deadlines |

---

## 6. Continuous Integration

`.github/workflows/ci.yml` runs on pushes to `main` and `develop` and on pull
requests to `main`. Every job must pass:

1. **Lint**: `ruff check` and `ruff format --check`
2. **Type check**: `mypy src/ tests/`
3. **Tests**: `pytest` with coverage on Python 3.11 and 3.12, with a real browser
4. **Build**: wheel and source distribution, followed by a check of the installed command
5. **Docker image**: builds the image, then checks its user and that it can write reports
6. **Dependency audit**: `pip-audit`
7. **Secret scan**: `detect-secrets`

Fake credentials in tests need a `# pragma: allowlist secret` comment on the same
line. Without it, the secret scan fails.
