# Security Model

## 1. Overview and Core Philosophy

Zelythion is built upon the **principle of explicit authorization and defensive safety by design**.
Security scanners interact directly with target web infrastructure; without strict built-in
guardrails, a scanner could easily become a vector for Server-Side Request Forgery (SSRF),
unintended denial of service, secret exfiltration, or accidental scanning of unauthorized hosts.

This document outlines the security architecture, threat mitigations, and validation controls
enforced across every layer of the Zelythion scanning engine.

---

## 2. Authorization and Consent Gate

Before any network request is issued, Zelythion enforces an explicit authorization gate:

1. **CLI Banner and Interactive Confirmation**:
   - Unless bypassed with `--yes` / `-y` (intended for automated CI/CD pipelines in authorized environments),
     the CLI prompts the operator to confirm that they have written authorization to scan the target.
2. **Deterministic Target URL Requirement**:
   - The target must be an absolute URL with an explicit scheme (`https://` or `http://`) and valid hostname.
3. **Audit Trail**:
   - Every generated report logs the scan configuration, timestamps (UTC), target URL, and execution profile.

---

## 3. Scope Enforcement and Target Validation

Scope enforcement prevents the scanner from escaping its designated target boundary.

### 3.1 Allowed Schemes
- Only `https` and `http` schemes are permitted (`ALLOWED_SCHEMES = {"https", "http"}`).
- Protocols such as `file://`, `gopher://`, `dict://`, `ftp://`, `ldap://`, `javascript:`, and `data:`
  are rejected immediately by `ScopeValidator.validate_target_url()`.

### 3.2 Host and Origin Normalization
- Target URLs are parsed using `urllib.parse`.
- Schemes and hostnames are normalized to lowercase.
- URL fragments (`#...`) are stripped immediately as they are client-side only.
- Default ports (80 for HTTP, 443 for HTTPS) are normalized.
- Trailing slashes in paths are normalized for deduplication while preserving query strings.

### 3.3 Subdomain Policy
- By default, subdomains of the target host are considered **out of scope**.
- Cross-origin links encountered during crawling are logged as discovered but never fetched.
- The crawler strictly checks `scope.is_url_in_scope(url)` before queuing any URL for traversal.

---

## 4. Anti-SSRF (Server-Side Request Forgery) Protections

SSRF protection ensures the scanner cannot be used to probe internal infrastructure, loopback
services, cloud metadata APIs, or local network devices.

### 4.1 Blocked IP Ranges and Addresses
The validator evaluates IP addresses against standard address ranges:
- **Loopback**: `127.0.0.0/8`, `::1`
- **Private (RFC 1918 & RFC 4193)**:
  - `10.0.0.0/8`
  - `172.16.0.0/12`
  - `192.168.0.0/16`
  - `fc00::/7` (IPv6 Unique Local)
- **Link-Local**:
  - `169.254.0.0/16` (IPv4)
  - `fe80::/10` (IPv6)
- **Multicast**: `224.0.0.0/4`, `ff00::/8`
- **Broadcast / Reserved**: `255.255.255.255`, `0.0.0.0/8`

### 4.2 Cloud Provider Metadata Endpoints
Explicitly blocked hostnames and IPs:
- `169.254.169.254` (AWS, GCP, Azure, DigitalOcean metadata)
- `100.100.100.200` (Alibaba Cloud metadata)
- `metadata.google.internal` (GCP metadata hostname)
- `metadata` (common internal DNS alias)
- `localhost` (standard loopback alias)

Attempts to scan any of these destinations raise a `PrivateDestinationError` and abort immediately.

---

## 5. Redirect Validation and Hop Limits

HTTP redirects represent a common vector for scope bypass: an authorized target at `https://example.com`
might redirect to `http://169.254.169.254/latest/meta-data/` or `https://internal.corp`.

Zelythion's `BoundedHttpClient` enforces:
1. **Per-Hop Scope Verification**:
   - Redirect targets are extracted from the `Location` header, defragged, and validated
     against `ScopeValidator.validate_url_in_scope()` *before* making the next request.
   - If a redirect points to an unapproved host or private destination, a `RedirectOutOfScopeError`
     is raised and the request chain terminates immediately.
2. **Hop Budget**:
   - Redirect chains are capped at `max_redirects` (default: 5). Infinite redirect loops
     or excessive chains trigger a `MaxRedirectsExceededError`.
3. **Redirect Loop Detection**:
   - Previously visited URLs in the redirect chain are tracked; circular redirects are detected
     and halted.

---

## 6. Resource Limits and DoS Mitigation

To prevent resource exhaustion on both the scanner host and the target system, strict bounds
are enforced at multiple levels:

| Parameter | Default | Range / Limit | Purpose |
|-----------|---------|---------------|---------|
| `timeout` | 10.0s | 1.0s – 120.0s | Per-request timeout |
| `connect_timeout` | 5.0s | 1.0s – 30.0s | TCP connect timeout |
| `max_scan_duration` | 300s (5m) | 10s – 3600s | Hard scan deadline |
| `max_pages` | 50 | 1 – 500 | Crawl page budget |
| `max_depth` | 2 | 0 – 10 | BFS crawl depth limit |
| `max_response_bytes` | 2 MB | 64 KB – 10 MB | Protection against response bombs |
| `rate_limit_per_second`| 5.0 req/s| 0.1 – 50.0 req/s | Polite scanning; prevents target overloading |

### 6.1 Decompression Bomb Protection
- Responses are streamed with byte limits.
- If the decompressed payload exceeds `max_response_bytes`, streaming stops immediately
  and a `ResponseTooLargeError` is raised.

---

## 7. Sensitive Data Redaction

Security reports and scan evidence must never inadvertently become exfiltration logs.
Zelythion implements multi-layer, one-way redaction:

### 7.1 Header Redaction
- **Request Headers**: `Authorization`, `Proxy-Authorization`, `Cookie`, `X-Api-Key`,
  `X-Auth-Token`, `Private-Token`.
- **Response Headers**: `Set-Cookie`, `X-Set-Cookie`.
- Values are replaced with `[REDACTED]` at the HTTP client boundary and re-verified at report serialisation.

### 7.2 URL Query Parameter Redaction
Sensitive query parameters (`token`, `api_key`, `secret`, `access_token`, `auth`, `password`,
`passwd`, `session`, `jwt`, `key`) are replaced with `[REDACTED]` in URLs stored in evidence
and reports.

### 7.3 Pattern-Based Body Redaction
Evidence excerpts are scanned for API keys, bearer tokens, private keys (`-----BEGIN PRIVATE KEY-----`),
and JWTs (`eyJ...`), masking sensitive sequences before findings are recorded.

---

## 8. Report Security and XSS Prevention

HTML reports are rendered locally and may be shared among stakeholders. If target-controlled content
(such as injected script tags in page titles, URLs, or headers) were rendered raw, viewing the report
would execute attacker code in the operator's browser.

Mitigations in `html_report.py`:
- All dynamic fields (`title`, `description`, `observed_value`, `url`, `component`, `remediation`)
  are escaped through `html.escape(quote=True)`.
- No external CDNs, fonts, or scripts are loaded (`<meta name="robots" content="noindex, nofollow">`).
  All styles and SVG icons are embedded directly.
- The document restricts script execution — no JavaScript is included in the generated HTML report.

---

## 9. Safe Scanning Modes (Passive vs. Active)

- **Passive Profile (Default)**:
  - Only HTTP `GET` and `HEAD` requests.
  - No form submissions.
  - No fuzzing payloads or injection strings sent.
  - Observation of headers, cookies, TLS transport, and rendered HTML structure.
- **Active Profile (Explicit Opt-in)**:
  - Requires `--profile active` and `--yes` confirmation.
  - Narrow, non-destructive probe requests (e.g., verifying status code behavior).
  - No credential stuffing, no brute forcing, no destructive SQL manipulation.
