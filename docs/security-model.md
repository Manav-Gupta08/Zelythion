# Security Model

## 1. Overview

A security scanner sends requests on behalf of its operator and processes whatever
comes back. Without guardrails it could be turned against internal services, overload
a target, or leak secrets through its reports. This document describes the controls
that prevent this. See [threat-model.md](threat-model.md) for the threats they address.

---

## 2. Authorization

- Before a scan, the CLI shows the authorization notice and asks the operator to
  confirm. Any answer other than yes ends the program without sending a request.
- `--yes` skips the prompt for automated use. Passing it is the operator's statement
  that the scan is authorized.
- Every report records the target, scan profile, start and end time (UTC), scanner
  version, and the number of requests sent.

---

## 3. Scan Scope

The scope is derived from the target URL and applied to every link and redirect.

| Rule | Behaviour |
|------|-----------|
| Schemes | `https` and `http` only |
| Host | The target's exact hostname. Subdomains are out of scope |
| Port | A target on port 80 or 443 allows both of those. A target on any other port allows only that port |
| Credentials | URLs that contain a user name or password are rejected |
| Length | URLs over 4096 characters are rejected |

Paths given with `--exclude` are never requested, not even through a redirect. `/admin`
excludes that path and everything below it, and `*` matches any characters.

Links that leave the scope are never requested. URLs are normalized before
they are compared: lowercase scheme and host, no default port, and no fragment.

---

## 4. SSRF Protection

### 4.1 Blocked Destinations

- Loopback: `127.0.0.0/8`, `::1`, `localhost`, and `*.localhost`
- Private: RFC 1918, `100.64.0.0/10`, `fc00::/7`, and every other range that is not
  globally routable
- Link-local, multicast, reserved, and unspecified addresses
- Cloud metadata services: `169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`,
  `168.63.129.16`, `192.0.0.192`, `metadata`, `metadata.google.internal`, and
  `metadata.internal`

The rules also apply to other spellings of an address, such as `2130706433`,
`0x7f000001`, `0177.0.0.1`, and `127.1`, and to IPv4 addresses embedded in IPv6
(mapped, 6to4, and NAT64).

### 4.2 Resolved Addresses

Hostnames are resolved once per scan. If any resulting address is blocked, the host is
rejected. The connection then goes to the validated address itself, so a DNS record
that changes later has no effect (DNS rebinding). Certificates are still verified
against the original hostname.

Proxy environment variables such as `HTTPS_PROXY` are ignored, because a proxy would
resolve names where the result cannot be checked.

### 4.3 Lab Mode

`--lab-mode` permits loopback and private addresses for scanning local test
environments. Link-local, multicast, reserved, and cloud metadata addresses stay
blocked.

---

## 5. Redirects

- Each redirect is checked against the scope before it is followed. A redirect out of
  scope raises `RedirectOutOfScopeError`.
- A request follows at most `max_redirects` redirects (default 5) and then raises
  `TooManyRedirectsError`. This also ends redirect loops.
- Each redirect counts against the request budget and the rate limit.

---

## 6. Resource Limits

| Setting | CLI option | Default | Range |
|---------|------------|---------|-------|
| `max_depth` | `--depth` | 2 | 0 to 10 |
| `max_pages` | `--max-pages` | 50 | 1 to 500 |
| `max_requests` | `--max-requests` | 200, or twice `--max-pages` if higher. With `--render` 500, or ten times `--max-pages`, up to 2000 | 1 to 2000 |
| `max_scan_duration` | `--max-duration` | 300 s | 10 to 3600 s |
| `requests_per_second` | `--rate` | 5 | 0.1 to 50 |
| `timeout` | `--timeout` | 10 s | 1 to 120 s |
| `connect_timeout` | | 5 s, or `timeout` if lower | 1 to 30 s |
| `max_concurrency` | | 5 | 1 to 20 |
| `max_response_size` | | 5 MB | 1 KB to 50 MB |
| `max_redirects` | | 5 | 0 to 20 |

Responses are streamed. The size limit applies to decompressed data and stops the
download as soon as it is exceeded (`ResponseSizeError`), which also covers compression
bombs. `timeout` limits the time taken to read a whole response body, so a server
cannot hold a connection open by sending one byte at a time.

A report states when a scan stopped at one of its budgets.

---

## 7. TLS

Certificates are always verified. A certificate that is expired, untrusted, or issued
for another host makes the request fail with `TlsError`. If this happens on the first
page, the scan fails with exit code 11.

`--insecure` turns verification off and is only accepted together with `--lab-mode`.

---

## 8. Login Credentials

`--auth-header` supplies the headers of a session that is already logged in. The scanner
never submits login forms and never stores credentials.

| Rule | Behaviour |
|------|-----------|
| Destination | Sent only to URLs in scope. For an `https` target, never sent over plain HTTP |
| Cookies set by the site | Ignored during a scan with a login. The supplied headers are sent unchanged |
| Reserved headers | `Host`, `User-Agent`, `Accept-Encoding`, and headers that frame a request cannot be set |
| Repeated by the target | Values of 8 or more characters are removed from responses before anything else sees them, including URL-encoded, HTML-escaped, and Base64 forms |
| Error messages | Never contain the value |
| Links that could change data | Not followed: links with words such as `logout`, or with `delete`, `remove`, or `cancel` at the start or end of a path segment or query parameter |
| Rejected login | The scan has the status `login_failed` and never exits with 0 |

Recognising links by name is a heuristic. A `GET` link that changes data under an innocent
name will be followed, so use a test account with few permissions.

A session whose cookie changes with every request may end during the scan. The scan then
reports that the target asked for a login.

---

## 9. Page Scripts

`--render` runs the scripts of the target in a headless browser. Without it, no code from the
target is ever executed.

| Rule | Behaviour |
|------|-----------|
| Network | The browser has no network access. Its proxy is a local port that refuses connections, WebRTC may not bypass it, and hostnames are not resolved |
| Requests of pages | Intercepted and sent by the scanner's HTTP client, so scope, address checks, redirects, rate, and budget apply |
| Allowed requests | `GET` requests for scripts and data. Forms, beacons, frames, new windows, images, and downloads are blocked |
| Login | Added by the HTTP client. Scripts cannot read the supplied headers or replace them. If the target repeats a value in its pages, the limits described in section 8 apply |
| Time | A page gets `timeout` seconds, not counting the time that requests wait for the rate limit. If a script blocks it, the page is closed, or the browser is restarted |
| Requests per page | At most 100 |
| Isolation | Each page gets a new browser profile, which is deleted afterwards. The browser's sandbox is always on |

If the browser cannot start its sandbox, the scan fails. There is no option to turn the
sandbox off.

Memory that a page uses is limited only by the browser.

---

## 10. Redaction

Redaction is one-way and happens when a finding is created, so secrets are never held
in a `ScanResult` or written to a report.

| Data | Treatment |
|------|-----------|
| Request headers | Values of `Authorization`, `Cookie`, `X-Api-Key`, and similar headers are replaced |
| Response headers | Values of `Set-Cookie`, `WWW-Authenticate`, and `Proxy-Authenticate` are replaced |
| Cookies | Findings name the cookie and its attributes, never its value |
| URLs | Values of parameters such as `token`, `api_key`, `password`, `session`, and `signature` are replaced, and user information is removed |
| Free text | Bearer tokens, JSON Web Tokens, AWS key IDs, private keys, and `password=...` style assignments are replaced |
| Control characters | Removed, so that a target cannot send escape sequences to the operator's terminal |

The full lists are in `src/zelythion/utils/__init__.py`. Pattern matching cannot
recognise every secret, so treat reports as confidential.

---

## 11. Report Safety

- All values in the HTML report are escaped with `html.escape(quote=True)`, and only
  `http` and `https` references become links.
- The report contains no scripts and loads nothing from the network. A
  Content-Security-Policy in the document enforces this if escaping ever fails.
- Target-controlled text shown in the terminal is escaped, so it cannot be interpreted
  as formatting.

---

## 12. Scan Profiles

- **Passive (default)**: sends only `GET` requests to URLs that the site links to and to
  its own script files, plus one request to port 80 for HTTPS targets. With `--render`, it also requests what the
  scripts of pages ask for. It submits no forms and sends no payloads.
- **Active**: reserved for future checks. No active checks exist yet, so this profile
  currently does the same as the passive one, and says so in the report.
