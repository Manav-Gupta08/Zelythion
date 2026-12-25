# Threat Model

## Document Information

| Field | Value |
|-------|-------|
| Product | Zelythion Security Scanner |
| Version | 0.6.x |
| Date | 2026-12 |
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
| Login credentials | High | Session cookies or tokens supplied with `--auth-header` |
| Target response data | Medium | Response headers and short excerpts are stored in findings, with secrets redacted |
| Scanner configuration | Medium | Contains target URL, scan profile, and resource limits |
| Scanner log output | Low-Medium | Verbose output contains URLs, with secrets redacted |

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
3. **DNS**: DNS is untrusted. Resolved addresses are validated before the scanner
   connects to them (see T-06).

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

**Threat:** A target server redirects to a cloud metadata endpoint (169.254.169.254)
or private address to make the scanner access internal services.

**Mitigations:**
- Every redirect is validated against the scope before the next request. Only the
  target's own hostname and port are allowed.
- `ScopeValidator` rejects private, loopback, link-local, multicast, reserved, and
  cloud metadata addresses, in every notation that the operating system accepts.
- The addresses that hostnames resolve to are checked in the same way (see T-06).

**Residual risk:** With `--lab-mode`, private and loopback addresses are permitted by
design. Cloud metadata endpoints stay blocked.

---

### T-02: Response Body–Based XSS in HTML Report

**Threat:** A target server returns a response body containing JavaScript or HTML
injection payloads. If the HTML report embeds this content unescaped, opening the
report in a browser could execute the payload.

**Mitigations:**
- All target-controlled content (URLs, header values, finding titles, evidence,
  descriptions) is processed through `html.escape()` before insertion into the
  HTML report template.
- The report contains no scripts, and its Content-Security-Policy blocks scripts and
  network requests.
- Target-controlled text is escaped in terminal output as well, and control characters
  are removed from it.

**Residual risk:** A future change to the template could miss an escape. The
Content-Security-Policy and the tests that inject markup into report fields are the
second line of defence.

---

### T-03: Secret Exfiltration via Findings

**Threat:** A target server includes credentials, API keys, or session tokens in
response headers (Set-Cookie, WWW-Authenticate) or response bodies. These values
should not appear in the scan report unredacted.

**Mitigations:**
- The models redact URLs, headers, and text when a finding is created. No check can
  bypass this, and secrets never reach a report generator.
- The HTTP client redacts sensitive headers before checks see the response. Cookie
  checks receive the raw header separately and report only names and attributes.
- Error messages and log output use redacted URLs.

**Residual risk:** Custom or non-standard secret formats may not be recognised. The
patterns should be extended as new formats are identified.

---

### T-04: Denial of Service by the Target

**Threat:** A target server sends a very large or highly compressed response, sends data
extremely slowly, or generates endless links, to exhaust the scanner's memory or time.

**Mitigations:**
- Responses are streamed. `max_response_size` (default 5 MB) applies to decompressed
  data, and the download stops as soon as it is exceeded.
- `timeout` limits the time taken to read a response body as a whole.
- Requests, pages, and scan duration have hard limits. The crawl queue is bounded by the
  request budget.
- HTML parsing stops after one million characters.

**Residual risk:** The timeout for response headers applies to each read, so a server that
sends headers one byte at a time can hold a connection for longer. The scan deadline is
checked between batches of requests and while rendered pages load, so a scan can overrun it by
the time that the requests in flight take to finish.

---

### T-05: Scan of Unauthorized Target

**Threat:** An operator scans a target they do not have authorization to test,
causing legal liability or damage to the target.

**Mitigations:**
- The CLI requires explicit confirmation before any scan begins (authorization gate).
- An authorization notice is shown with the prompt and at the top of every HTML report.
- The `--yes` flag skips the prompt but the operator still explicitly passes it.
- The scanner is passive by default — it does not submit forms or send probing payloads.
- Documentation clearly states authorization requirements.

**Residual risk:** No technical enforcement can prevent an operator from lying about
authorization. This is a legal and procedural control, not a technical one.

---

### T-06: DNS Rebinding Attack

**Threat:** `example.com` resolves to a public address when it is checked and to
192.168.1.1 when the connection is made, so the connection goes to an internal host.

**Mitigations:**
- `AddressPinningTransport` resolves each hostname once per scan, validates every
  address, and connects to a validated address. No second lookup takes place.
- Proxy environment variables are ignored, because a proxy would resolve the name again
  on its own side.

**Residual risk:** An address can be public and still route to an internal service, for
example through split-horizon routing. Use egress firewall rules where this matters.

---

### T-07: Report File Overwrite

**Threat:** The operator specifies a report output path that overwrites an important file.

**Mitigation:** Report writing uses standard `open(path, "w")` — the OS file permission
model applies. No special protection is implemented beyond what the operator's file
system enforces.

---

### T-08: Exposure or Misuse of Login Credentials

**Threat:** Credentials supplied for a scan reach another host, the network in clear text, or
a report. Or the crawler follows a link that deletes data on behalf of the logged-in account.

**Mitigations:**
- Credentials are sent only to URLs in scope, and only over HTTPS if the target uses HTTPS.
- `Credentials.scrub()` removes them from response headers, bodies, URLs, and error messages
  before checks run.
- Links that could end the session or change data are not followed, and `--exclude` blocks
  further paths. Only `GET` requests are sent.
- Credentials can be read from a file, which keeps them out of the shell history and the
  process list.

**Residual risk:** State-changing links are recognised by name, so some can be missed. A
target can repeat a credential in an encoding that is not recognised. Values shorter than 8
characters are not removed from responses. Use a test account with few permissions.

---

### T-09: Hostile Scripts in Rendered Pages

**Threat:** With `--render`, scripts of the target run on the operator's machine. They could
attack internal services, send data elsewhere, act on behalf of the logged-in account, stall the
scan, or exploit a browser vulnerability.

**Mitigations:**
- Scripts run only if the operator asks for it.
- The browser cannot reach the network. The scanner sends the requests of pages, with the same
  scope, address checks, and limits as its own, and only if they are `GET` requests. Tests check
  that WebSocket, WebRTC, preconnect, and worker traffic cannot get out.
- The browser cannot resolve hostnames, so scripts cannot send data in DNS lookups.
- The login is added outside the browser, so scripts do not see it, unless the target repeats it in
  a form that is not recognised (T-08).
- Each page has a time limit, a request limit, and a browser profile of its own.
- The browser's sandbox is always on. If it is not available, the scan fails.

**Residual risk:** A vulnerability in the browser itself could be exploited, so keep it up to
date with `playwright install --only-shell chromium`, and scan untrusted sites from an isolated
machine. A page can use a lot of memory and CPU time until its time limit ends. Scripts can send
`GET` requests to any path of the target, as they can in a visitor's browser.

---

## 6. Out-of-Scope Threats (Current Version)

These threats are out of scope for the current CLI-only version:

- Multi-tenant abuse (no service layer exists yet).
- API authentication bypass (no API exists yet).
- Container escape (depends on the container runtime and host).
- Scan database injection (no database yet).

These will be addressed if an API or service layer is introduced.

---

## 7. Security Properties Guaranteed by Design

| Property | Mechanism |
|----------|-----------|
| Scope-bounded scanning | `ScopeValidator` enforced on every URL and every redirect hop |
| No private IP access | `ScopeValidator.check_ip()` runs on URLs and on resolved addresses, unless lab mode is on |
| Cloud metadata blocked | Metadata addresses and hostnames are always blocked, including in lab mode |
| TLS verification on by default | `verify_tls=False` is rejected unless lab mode is on |
| Request budget enforced | `max_requests`, `max_pages`, `max_depth`, `max_scan_duration` all bounded |
| Rate limiting enforced | `_TokenBucket` enforces `requests_per_second` |
| Sensitive data redacted | Findings redact their own fields on construction |
| XSS-safe HTML reports | `html.escape()` on all embedded content |
| No credential stuffing | Only headers supplied by the operator are sent. Login forms are never submitted |
| No destructive actions | Only GET requests are sent |
| Page scripts cannot reach the network | The browser's only proxy refuses connections. The scanner sends the requests it allows |

---

## 8. Residual Risks and Accepted Limitations

| Risk | Accepted? | Notes |
|------|-----------|-------|
| Slowly sent response headers can outlast `timeout` | Accepted | Bounded per read (T-04) |
| Operator misuse / scanning without authorization | Accepted (procedural) | Technical controls are supplementary |
| Browser vulnerabilities, and memory used by hostile pages | Accepted | Only with `--render`. Limited by the browser's sandbox and a time limit (T-09) |
| Non-standard secret patterns in bodies | Accepted | Regex set will expand over time |
| Heuristic checks (DSC-001, DSC-002, DSC-004) may false-positive | Accepted | Documented in each check |

---

## 9. Review Schedule

This threat model must be reviewed when:
- A new check type is added that sends active probes.
- A service layer (API, web UI, database) is introduced.
- The scanner is deployed as a service.
- A significant new dependency is added.
- A security incident or near-miss occurs.
