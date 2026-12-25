# Zelythion Architecture

## Overview

Zelythion is a command-line application with one job per module. A scan flows in
one direction:

```
              cli.py
                │  ScanConfig
                ▼
          orchestrator.py ──────────────► ScanResult ──► reporting/
            │         │                                   json_report.py
            │         │ HttpResponse                      html_report.py
            ▼         ▼
       crawler.py   checks/ ──► Finding
            │        headers, csp, cookies,
            │        tls, disclosure, integrity,
            │        forms, libraries, cors,
            │        secrets, caching
            ▼
      http_client.py ──► page.py  (HTML parsing)
            │    ▲
            │    └── browser.py  (runs page scripts, only with --render)
            ▼
       transport.py  (resolves, validates, and pins addresses)
            │
            ▼
        target site
```

`scope.py` is consulted at each network step: for the target URL, for every
discovered link, for every redirect, and for every resolved IP address.

## Module Responsibilities

### cli.py
- Commands, options, and the authorization prompt.
- Writes reports to stdout or a file, and everything else to stderr.
- Maps the scan result to an exit code.

### config.py
- `ScanConfig`: a frozen Pydantic model with bounds on every resource limit.
- `verify_tls` can only be turned off together with `lab_mode`.

### orchestrator.py
- Runs a scan from start to finish and always returns a `ScanResult`, including
  for unreachable targets, timeouts, and Ctrl+C.
- Runs every check on every page. A check that raises is recorded as an error and
  does not stop the others.
- For HTTPS targets on port 443, sends one extra request to port 80 to see whether
  the site is also served over plain HTTP.
- Merges repeated findings: a header missing on 40 pages is one finding that lists
  40 URLs.

### crawler.py
- Breadth-first discovery of same-host links, up to the depth, page, and request
  budgets.
- Fetches up to `max_concurrency` pages at a time and yields them in a stable
  order, so that two scans of the same site produce the same report.
- Follows links only. Forms are never submitted.

### scripts.py
- `ScriptLoader`: collects the script files that pages use, and loads those within the scan
  scope once all pages are done. Files that the browser has loaded are not requested again, except after a server error,
  or if they were dropped from memory because all scripts together exceed 50 MB.
- Only checks with `runs_on_scripts` run on them.
- Counts the files that were left out, which the report lists as limitations.

### http_client.py
- `BoundedHttpClient`: rate limit, request budget, timeouts, response size cap, and
  redirect handling.
- Checks each redirect against the scan scope before following it.
- Redacts sensitive headers. `Set-Cookie` headers stay available to the cookie
  checks in a separate field, `HttpResponse.set_cookies`.

### browser.py
- `BrowserRenderer`: opens pages in a headless browser and adds the links and resources
  that their scripts create to `HttpResponse.page`. Used only with `--render`.
- The page itself is not requested again: the browser gets the response that the crawler
  already has. Everything else that a page asks for goes through `BoundedHttpClient`.
- Playwright runs on an event loop in its own thread. It is an optional dependency and is
  imported when a scan starts.

### transport.py
- `AddressPinningTransport`: resolves each hostname once per scan, rejects it if any
  address is unsafe, and connects to the validated address.

### auth.py
- `Credentials`: decides which requests carry the login headers, and removes their values
  from responses and messages.

### scope.py
- URL normalization, scheme and port rules, the scope allowlist, and exclusions.
- Classification of IP addresses, including alternative IPv4 spellings and IPv4
  addresses embedded in IPv6.

### page.py
- One parser pass per page, shared by the crawler and the checks.

### checks/
- One class per check, derived from `BaseCheck`. `ALL_CHECKS` is the registry.
- Checks receive a response and return `list[Finding]`. They have no side effects
  and cannot send requests.

### models.py
- `Finding`, `Evidence`, `ScanResult`, and the enumerations.
- URL, header, and text fields redact secrets when the model is constructed, so a
  check cannot forget to do it.

### settings.py
- `load_settings`: reads a TOML file whose keys are option names. The values become the
  defaults of the options, and have the same limits.
- Refuses credentials and the options that confirm authorization or lower a protection.

### baseline.py
- `Baseline`: reads the JSON report of an earlier scan and adds a comparison to a
  `ScanResult`. In doubt, a finding counts as new.

### reporting/
- Deterministic JSON, self-contained HTML, and SARIF, all rendered from `ScanResult`.

### utils/
- The redaction rules, used by every other module.

## Adding a Check

1. Derive a class from `BaseCheck`, set its metadata, and implement `run()`:

   ```python
   class MissingExampleHeaderCheck(BaseCheck):
       check_id = "HDR-009"
       name = "Missing Example-Header"
       description = "Checks whether HTML responses include Example-Header."
       owasp = OWASP_A02
       detection_method = DetectionMethod.passive_header

       def run(self, response: HttpResponse) -> list[Finding]:
           if not is_html_page(response) or response.header("example-header"):
               return []
           return [self._finding(response, title=..., severity=..., ...)]
   ```

2. Add an instance to `ALL_CHECKS` in `checks/__init__.py`. The CLI, the
   orchestrator, and `zelythion checks list` pick it up from there.
3. Add tests for a response that triggers the check and one that does not.
4. Add a row to [owasp-coverage.md](owasp-coverage.md).

## Design Decisions

### Why a src/ layout?
It prevents accidental imports from the project root, so tests run against the
installed package.

### Why Pydantic for configuration and models?
Validation at construction catches mistakes before any network activity. Frozen
models cannot be changed afterwards.

### Why are addresses pinned?
Checking a hostname before a request says nothing about where the connection will
go: a public name can resolve to a private address, or to a different address the
second time it is looked up. Validating the resolved address and then connecting to
that same address closes the gap. The original hostname is still used for the `Host`
header, SNI, and certificate verification.

### Why are proxy environment variables ignored?
A proxy resolves names on its own side, where the resulting address cannot be
validated.

### Why does the browser have no network access?
A browser resolves names, follows redirects, and opens connections by its own rules. If it
could reach the network, a page could get around the scope, the address checks, and the
request budget. Intercepting its requests is not enough, because WebSocket, WebRTC, and
preconnect traffic is not intercepted. The browser is therefore given a proxy that refuses
every connection, it cannot resolve hostnames, and the scanner fetches what pages need.

### Why does the browser add to a page instead of replacing it?
Scripts also remove elements. A check that looks only at the final page would miss an
insecure resource that the server did send.

### Why is TLS verification tied to lab mode?
A scanner that accepts any certificate can be fed false results by anyone on the
network path. `--insecure` exists for local test environments with self-signed
certificates and therefore requires `--lab-mode`.
