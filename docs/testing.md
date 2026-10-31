# Testing and Quality Assurance Guide

## 1. Overview

Zelythion adheres to strict automated testing standards. Because a security scanner
interacts with potentially hostile network endpoints, regression testing and boundary verification
are critical to ensuring that safety controls cannot be bypassed.

Key testing principles:
- **No live network calls in standard test suites**: All network interactions use `httpx.MockTransport`
  with predetermined request/response fixtures.
- **Deterministic and reproducible**: Tests run identically across environments without external dependencies.
- **Strict typing**: Static analysis with `mypy --strict` passes with zero errors or suppressions.
- **High test coverage**: Code coverage is maintained well above the mandatory 70% threshold.

---

## 2. Test Suite Organization

```
tests/
├── conftest.py                      # Shared fixtures (mock transport, config, findings)
└── unit/
    ├── test_scope.py                # Target validation, SSRF, scheme, private IPs (45 tests)
    ├── test_config.py               # Pydantic configuration bounds and validation (17 tests)
    ├── test_models.py               # Finding, ScanResult, Evidence, and immutability (25 tests)
    ├── test_http_client.py          # Bounded client, timeouts, redirects, redaction (29 tests)
    ├── test_checks.py               # Security header checks & cookie checks (50 tests)
    ├── test_tls_checks.py           # Transport & HTTPS enforcement checks (23 tests)
    ├── test_disclosure_checks.py    # Directory listing, verbose errors, mixed content (32 tests)
    ├── test_crawler.py              # BFS crawler, link extraction, bounds, deduplication (22 tests)
    ├── test_json_report.py          # JSON serialization, redaction, sorting, file output (25 tests)
    └── test_html_report.py          # HTML generation, XSS prevention, CDN isolation (25 tests)
```

Total active tests: **283 passing unit tests**.

---

## 3. Running Tests Locally

### Run the Full Test Suite
```bash
# Quick test run
pytest

# Verbose test run with short tracebacks
pytest -v --tb=short
```

### Run Tests with Coverage Report
```bash
# Terminal report with missing lines
pytest --cov=zelythion --cov-report=term-missing

# Generate XML coverage for IDE / CI integration
pytest --cov=zelythion --cov-report=xml
```

### Run Focused Subsets
```bash
# Test scope and SSRF protection only
pytest tests/unit/test_scope.py

# Test security checks (headers, cookies, TLS, disclosure)
pytest tests/unit/test_checks.py tests/unit/test_tls_checks.py tests/unit/test_disclosure_checks.py

# Test reporting and XSS escaping
pytest tests/unit/test_html_report.py tests/unit/test_json_report.py
```

---

## 4. Linting, Formatting, and Type Checking

All code contributions must pass automated linting and type checking before merging.

### Ruff Lint and Format
```bash
# Run Ruff linter
ruff check .

# Run Ruff linter with auto-fix
ruff check --fix .

# Verify formatting without altering files
ruff format --check .

# Auto-format all files
ruff format .
```

### Static Type Checking with Mypy
```bash
# Check both library source code and test files in strict mode
mypy src/ tests/
```

Configured Mypy flags (enforced in `pyproject.toml`):
- `strict = true`
- `warn_return_any = true`
- `warn_unused_configs = true`
- `ignore_missing_imports = false`

---

## 5. Security Regression Testing Areas

| Area | Key Test Cases |
|------|----------------|
| **SSRF Mitigation** | Loopback IPv4 (`127.0.0.1`), IPv6 (`::1`), link-local (`169.254.169.254`), private RFC 1918 blocks, cloud metadata hostnames (`metadata.google.internal`), uppercase/mixed-case hostname normalization. |
| **Redirect Boundaries** | Cross-host redirects outside scope, redirect chains exceeding budget, redirects from HTTPS to HTTP, redirect loops. |
| **XSS in Reporting** | Target response containing `<script>` or `<img onerror=...>` in title, description, URL, or header values verified to be escaped in HTML reports. |
| **Secret Redaction** | `Authorization` headers, cookies with session IDs, query parameters containing tokens or API keys verified to be sanitized in evidence models and JSON/HTML reports. |
| **Resource Limits** | Responses exceeding `max_response_bytes`, crawl depth exceeding `max_depth`, crawl page count exceeding `max_pages`. |

---

## 6. Continuous Integration (CI)

The GitHub Actions CI pipeline (`.github/workflows/ci.yml`) automatically executes on every
push and pull request to `main` across Python 3.11 and 3.12:

1. **Lint Job**: `ruff check` and `ruff format --check`
2. **Type Check Job**: `mypy src/ tests/`
3. **Test Job**: `pytest` with coverage upload
4. **Build Job**: Wheel and source distribution packaging verification
5. **Dependency Audit**: `pip-audit` for known vulnerabilities
6. **Secret Scanning**: `detect-secrets` scan
