# Threat Model

## Document Information

| Field | Value |
|-------|-------|
| Product | Zelythion Security Scanner |
| Version | 0.1.x |
| Date | 2026-10 |
| Status | Living document — updated as capabilities expand |

---

## 1. Overview

Zelythion is a local CLI application for authorized web security testing.
It connects to a target web application over HTTP/HTTPS, fetches pages passively,
and analyzes responses for security weaknesses.

This threat model considers:
- The scanner itself as a potential attack vector.
- The operator (person running the scanner).
- The target application.
- The network path between the scanner and the target.
- Report output and storage.

---

## 2. Assets

| Asset | Sensitivity | Notes |
|-------|-------------|-------|
| Scan report | High | May contain security weaknesses of a target application |
| Operator credentials | High | Any credentials configured for authenticated scans |
| Target response data | Medium | Headers, cookies, and body excerpts are stored in findings |
| Scanner configuration | Medium | Contains target URL, scan profile, and resource limits |
| Scanner log output | Low-Medium | Debug logs may contain URLs and truncated response data |

---

## 3. Trust Boundaries

```
┌─────────────────────────────────────────┐
│              Operator workstation        │
│  ┌─────────────────────────────────┐    │
│  │   Zelythion CLI process          │    │
│  │   (runs with operator privileges)│    │
│  └──────────────┬──────────────────┘    │
└─────────────────┼───────────────────────┘
                  │ HTTP/HTTPS (trust boundary)
┌─────────────────▼───────────────────────┐
│       Target web application             │
│  (untrusted — all responses are adversarial input) │
└─────────────────────────────────────────┘
```

Key trust boundaries:
1. **Network**: All target responses are untrusted input. Malformed responses,
   oversized bodies, and injection payloads in headers and HTML are expected.
2. **File system**: The operator's file system is trusted for report writing.
   Report paths come from the operator, not the target.
3. **DNS**: DNS is untrusted. DNS rebinding attacks (resolving to a private IP
   after scope validation) are a documented limitation.

---

## 4. Threat Actors

| Actor | Motivation | Capability |
|-------|-----------|-----------|
| Target server operator | Block or mislead scanner | Control of HTTP responses |
| Network attacker (MitM) | Intercept scan traffic or reports | Network access on path |
| Malicious report consumer | Exploit XSS in HTML report | Access to report file |
| Unauthorized scanner user | Scan targets without permission | Physical/logical access to scanner |

---

## 5. Threat Scenarios

### T-01: SSRF via Redirect Chain

**Threat:** A target server returns a 301 redirect to a cloud metadata endpoint
(169.254.169.254) or private IP to make the scanner exfiltrate internal data.

**Mitigations:**
- Every redirect hop is validated against the scope before the next request.
- `ScopeValidator._check_host_safety()` rejects private IPs, loopback, link-local,
  multicast, and cloud metadata addresses.
- `PrivateDestinationError` is raised and the redirect chain is terminated.

**Residual risk:** DNS rebinding — if the target's hostname resolves to a safe IP
during scope validation but then resolves to a private IP at connection time, the OS
may still connect. Full mitigation requires connection-time IP revalidation (planned).

---

### T-02: Response Body–Based XSS in HTML Report

**Threat:** A target server returns a response body containing JavaScript or HTML
injection payloads. If the HTML report embeds this content unescaped, opening the
report in a browser could execute the payload.

**Mitigations:**
- All target-controlled content (URLs, header values, finding titles, evidence,
  descriptions) is processed through `html.escape()` before insertion into the
  HTML report template.
- No `innerHTML` assignments or `eval()` calls are present in the report template.
- The report includes `<meta name="robots" content="noindex, nofollow">`.

**Residual risk:** Complex HTML parsing edge cases. The `html.escape()` function
is the authoritative escaping mechanism for Python's standard library. Test suite
covers XSS payload injection in all content fields.

---

### T-03: Secret Exfiltration via Findings

**Threat:** A target server includes credentials, API keys, or session tokens in
response headers (Set-Cookie, WWW-Authenticate) or response bodies. These values
should not appear in the scan report unredacted.

**Mitigations:**
- `SENSITIVE_RESPONSE_HEADERS` and `SENSITIVE_REQUEST_HEADERS` are redacted by the
  HTTP client before responses are returned to checks.
- `redact_url_query_params()` replaces values of sensitive URL parameters.
- `redact_body_excerpt()` applies regex patterns to strip Bearer tokens, API keys,
  password fields, and Basic auth from body excerpts.
- A final redaction pass runs in `json_report.py` at serialization time.

**Residual risk:** Custom or non-standard secret patterns may not be detected by the
current regex set. The regex set should be updated as new secret formats are identified.

---

### T-04: Denial of Service via Oversized Response

**Threat:** A target server sends a very large response body (or a zip-bomb via
compressed content) to exhaust the scanner's memory.

**Mitigations:**
- `max_response_size` (default 5 MB) caps how many bytes are read per response.
- `ResponseSizeError` is raised if the limit is exceeded.
- `httpx` decompression errors are caught and classified as `DecompressionError`.

**Residual risk:** The limit is enforced after decompression starts. A highly compressed
body may cause a brief memory spike before the limit is detected. Streaming decompression
mitigates this but does not eliminate it.

---

### T-05: Scan of Unauthorized Target

**Threat:** An operator scans a target they do not have authorization to test,
causing legal liability or damage to the target.

**Mitigations:**
- The CLI requires explicit confirmation before any scan begins (authorization gate).
- The `--yes` flag skips the prompt but the operator still explicitly passes it.
- The scanner is passive by default — it does not submit forms or send probing payloads.
- Documentation clearly states authorization requirements.
- AUTHORIZATION_NOTICE is displayed before every scan.

**Residual risk:** No technical enforcement can prevent an operator from lying about
authorization. This is a legal and procedural control, not a technical one.

---

### T-06: DNS Rebinding Attack

**Threat:** `example.com` resolves to a safe IP during scope validation, but at
connection time the DNS record changes to 192.168.1.1. The scope check passes but
the connection goes to an internal host.

**Current status:** This is a **known, documented limitation** of the current implementation.
The scope validator checks the hostname string and detects literal private IPs embedded
in URLs. It does not perform DNS resolution during validation.

**Planned mitigation:** Connection-time IP revalidation using a custom httpx transport
that validates the resolved IP after the OS resolves it but before bytes are sent.

---

### T-07: Report File Overwrite

**Threat:** The operator specifies a report output path that overwrites an important file.

**Mitigation:** Report writing uses standard `open(path, "w")` — the OS file permission
model applies. No special protection is implemented beyond what the operator's file
system enforces.

---

## 6. Out-of-Scope Threats (Current Version)

These threats are out of scope for the current CLI-only version:

- Multi-tenant abuse (no service layer exists yet).
- API authentication bypass (no API exists yet).
- Container escape (not containerized yet).
- Scan database injection (no database yet).

These will be addressed when the API and service layer are introduced (Phase 10).

---

## 7. Security Properties Guaranteed by Design

| Property | Mechanism |
|----------|-----------|
| Scope-bounded scanning | `ScopeValidator` enforced on every URL and every redirect hop |
| No private IP access | `_reject_unsafe_ip()` rejects RFC 1918, loopback, link-local, multicast |
| Cloud metadata blocked | Literal metadata IPs and hostnames blocked before socket open |
| TLS verification on by default | `httpx.Client(verify=True)` — never disabled without explicit lab mode |
| Request budget enforced | `max_requests`, `max_pages`, `max_depth`, `max_scan_duration` all bounded |
| Rate limiting enforced | `_TokenBucket` enforces `requests_per_second` |
| Sensitive data redacted | Multi-layer redaction before evidence enters findings or reports |
| XSS-safe HTML reports | `html.escape()` on all embedded content |
| No credential stuffing | No login attempt logic exists in passive profile |
| No destructive actions | No DELETE, POST, or PUT requests in passive profile |

---

## 8. Residual Risks and Accepted Limitations

| Risk | Accepted? | Notes |
|------|-----------|-------|
| DNS rebinding (connection-time revalidation gap) | Temporary | Planned mitigation in future phase |
| Operator misuse / scanning without authorization | Accepted (procedural) | Technical controls are supplementary |
| Non-standard secret patterns in bodies | Accepted | Regex set will expand over time |
| Heuristic checks (DSC-001, DSC-002, DSC-004) may false-positive | Accepted | Documented in each check |

---

## 9. Review Schedule

This threat model must be reviewed when:
- A new check type is added that sends active probes.
- A service layer (API, web UI, database) is introduced.
- The scanner is containerized or deployed as a service.
- A significant new dependency is added.
- A security incident or near-miss occurs.
