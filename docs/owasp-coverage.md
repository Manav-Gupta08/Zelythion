# OWASP Coverage Matrix

This document maps each implemented Zelythion check to the relevant OWASP Top 10:2025 category,
CWE identifiers, detection mode, evidence requirements, and known limitations.

A check listed here represents **implemented and tested** functionality.
Planned items are listed separately and must not be treated as delivered coverage.

> **Disclaimer:** Black-box HTTP scanning has inherent coverage limits. Categories that require
> internal evidence (source code, database queries, session state, cryptographic
> storage, internal logging configuration) cannot be fully evaluated without
> additional access. This matrix documents what is and is not achievable through
> passive external observation.

---

## Legend

| Symbol | Meaning |
|--------|---------|
| ✅ | Implemented and tested |
| 🔶 | Partial coverage — some sub-categories only |
| 📋 | Planned — not yet implemented |
| ❌ | Not achievable via passive black-box HTTP scanning alone |

---

## A01 — Broken Access Control

| Check ID | Description | Mode | Evidence Required | Limitations | Status |
|----------|-------------|------|-------------------|-------------|--------|
| COR-001 | CORS headers that let untrusted origins read logged-in data | Passive | Fixed header values | Sites that allow whatever origin asks are missed | ✅ |
| — | Insecure direct object reference | Active | Enumerable IDs returning 200 | Needs authenticated session | 📋 |
| — | Path traversal | Active | Escaped path in response or 200 on ../../ | Needs active probe | 📋 |
| — | SSRF via URL parameter probe | Active | Out-of-band callback or a specific error | Part of A01 since the 2025 edition | 📋 |

COR-001 reports the origin `null`, and `http://` origins on HTTPS sites, if credentials are allowed
too. Origins on the visitor's own computer, such as `http://localhost:3000`, are left out. The
scanner sends no `Origin` header. `Access-Control-Allow-Origin: *` is not reported,
because browsers do not allow it together with a login.

**Black-box limit:** Authorization decisions are server-side. Whether a user can access a resource
depends on session state not available to a passive scanner.

---

## A02 — Security Misconfiguration

| Check ID | Description | Mode | Confidence | CWE | Status |
|----------|-------------|------|-----------|-----|--------|
| HDR-001 | Missing Content-Security-Policy | Passive | Confirmed | CWE-693, CWE-1021 | ✅ |
| HDR-002 | Missing X-Content-Type-Options | Passive | Confirmed | CWE-693 | ✅ |
| HDR-003 | Missing X-Frame-Options / frame-ancestors | Passive | Confirmed | CWE-1021 | ✅ |
| HDR-005 | Missing Referrer-Policy, or one that exposes full URLs | Passive | Confirmed | CWE-200 | ✅ |
| HDR-006 | Missing or invalid Permissions-Policy | Passive | Confirmed | CWE-693 | ✅ |
| HDR-007 | Server software version disclosure | Passive | Confirmed | CWE-200 | ✅ |
| HDR-008 | Content-Security-Policy that allows inline scripts, any host, or data: URLs | Passive | Confirmed | CWE-693 | ✅ |
| CKI-001 | Cookie missing Secure flag | Passive | Confirmed | CWE-614, CWE-311 | ✅ |
| CKI-002 | Cookie missing HttpOnly flag | Passive | Confirmed | CWE-1004, CWE-79 | ✅ |
| CKI-003 | Cookie missing/weak SameSite attribute | Passive | Confirmed | CWE-352, CWE-1275 | ✅ |
| DSC-001 | Directory listing exposed | Passive | Probable | CWE-548, CWE-200 | ✅ |
| DSC-002 | Verbose error page / stack trace | Passive | Probable | CWE-209, CWE-200 | ✅ |
| DSC-003 | X-Powered-By / technology disclosure headers | Passive | Confirmed | CWE-200, CWE-16 | ✅ |
| SEC-001 | Private key or access token exposed in a page or script file | Passive | Probable | CWE-200, CWE-798 | ✅ |
| CCH-001 | Session cookie in a response that shared caches may store | Passive | Probable | CWE-524 | ✅ |

HDR-008 does not report `'unsafe-eval'`, or allowed hosts that also serve scripts of others, such
as public CDNs.

SEC-001 finds private keys, and secrets of AWS, GitHub, GitLab, Slack, Stripe, SendGrid, npm, Shopify,
and OpenAI, by their format. It searches responses with any status, and the script files that pages
load from the scanned host. Script files on other hosts are not searched, nor is what scripts add
to a page. Files that only scripts load are found with `--render`.

CCH-001 reads what `Cache-Control` allows. Whether a cache in front of the site really stores the
response is not tested. A session cookie that only new visitors get is seen on the first page that
sets it, and not on later ones.

Some of these CWEs are listed under other categories by OWASP: CWE-548 and CWE-1275 under
A01, and CWE-209 under A10. The checks are mapped to A02 because its description names their
causes: missing security headers, directory listings, and stack traces shown to users.

---

## A03 — Software Supply Chain Failures

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| LIB-001 | JavaScript library with known vulnerabilities (CWE-1395) | Passive | Only if the address of a script names the version | ✅ |
| — | Dependency manifest analysis | Configuration | Requires access to package.json / requirements.txt | 📋 |

LIB-001 knows 13 libraries: jQuery, jQuery UI, Bootstrap, AngularJS, Lodash, Handlebars, Underscore,
Knockout, Mustache, Prism, Select2, DataTables, and Video.js. Its list of vulnerabilities is part of
the scanner, as of December 2026, and is not complete. No finding does not mean that a library is
safe.

**Black-box limit:** Other dependencies and build pipelines are not visible from outside.

---

## A04 — Cryptographic Failures

| Check ID | Description | Mode | Confidence | CWE | Status |
|----------|-------------|------|-----------|-----|--------|
| HDR-004 | Missing Strict-Transport-Security (HSTS) | Passive | Confirmed | CWE-319, CWE-523 | ✅ |
| TLS-001 | Target accessible over plain HTTP | Passive | Confirmed | CWE-319, CWE-311 | ✅ |
| TLS-002 | HTTP URL does not redirect to HTTPS | Passive | Confirmed | CWE-319 | ✅ |
| TLS-003 | Sensitive path (login, admin, payment) served over HTTP | Passive | Probable | CWE-319, CWE-311, CWE-522 | ✅ |
| DSC-004 | Mixed content — HTTP resources on HTTPS page | Passive | Probable | CWE-319, CWE-829 | ✅ |
| TLS-004 | TLS certificate expires within 14 days | Passive | Confirmed | CWE-298 | ✅ |
| FRM-001 | Form that sends a password in the URL, or unencrypted from an HTTPS page | Passive | Confirmed (unencrypted), Probable or Tentative (URL) | CWE-598, CWE-319, CWE-523 | ✅ |

FRM-001 has tentative confidence if a form has no `method`: browsers then use GET, but a script may
handle the form instead.

TLS-001 and TLS-002 also run against port 80 of HTTPS targets. A certificate that is already
expired, untrusted, or issued for another host is not a finding: it stops the scan with a TLS
error and exit code 11.

**Black-box limit:** Supported cipher suites and protocol versions can only be determined with
many separate handshakes, which Zelythion does not perform. Use `ssllabs.com` or `testssl.sh` for deep TLS analysis.

---

## A05 — Injection

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| INJ-001 | Reflected XSS indicator | Active | Requires sending a harmless marker and finding it in the response | 📋 |
| INJ-002 | SQL error injection via active probe | Active | Requires active testing enabled | 📋 |
| INJ-003 | Server-Side Template Injection | Active | Requires active testing and response correlation | 📋 |

**Black-box limit:** Injection vulnerabilities require sending test payloads and
observing responses. Passive scanning cannot confirm exploitability — it can only
identify potential input locations.

---

## A06 — Insecure Design

**Black-box limit:** Architectural decisions cannot be assessed from HTTP responses alone.
Authentication flows, session management design, and privilege separation require
authenticated testing and manual review.

---

## A07 — Authentication Failures

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| CKI-001 | Cookie missing Secure flag (session exposure) | Passive | Confirmed when HTTPS target sets insecure cookies | ✅ |
| CKI-002 | Cookie missing HttpOnly (XSS session theft) | Passive | Observed, not confirmed exploitable | ✅ |
| AUTH-001 | Authentication bypass | Active | Requires active probe + configured credentials | 📋 |
| AUTH-002 | Weak session ID entropy | Passive | Requires collecting multiple session IDs | 📋 |
| AUTH-003 | Login page without HTTPS | Passive | Covered partially by TLS-003 | 🔶 |

---

## A08 — Software or Data Integrity Failures

| Check ID | Description | Mode | Confidence | CWE | Status |
|----------|-------------|------|-----------|-----|--------|
| SRI-001 | Third-party script or stylesheet without an integrity hash | Passive | Confirmed | CWE-353, CWE-829 | ✅ |

**Black-box limit:** Resources added by scripts are only seen with `--render`. Update signing and deserialization
cannot be assessed from outside.

---

## A09 — Security Logging and Alerting Failures

**Black-box limit:** Whether security events are being logged cannot be determined from
external HTTP scanning. Internal audit trail verification requires access to application
logs or monitoring infrastructure.

---

## A10 — Mishandling of Exceptional Conditions

No check is mapped to this category. DSC-002 detects one symptom, error details shown to
users, and is listed under A02.

**Black-box limit:** Whether an application fails safely depends on internal error handling
that passive observation rarely triggers.

---

## Coverage Summary

| Category | Implemented Checks | Planned | Not Achievable (Black-box) |
|----------|-------------------|---------|---------------------------|
| A01 Broken Access Control | 1 | 3 | Many |
| A02 Security Misconfiguration | 15 | 0 | Few |
| A03 Software Supply Chain Failures | 1 | 1 | Most |
| A04 Cryptographic Failures | 7 | 0 | TLS internals |
| A05 Injection | 0 | 3 | Many |
| A06 Insecure Design | 0 | 0 | Most |
| A07 Authentication Failures | 0 (partial via CKI-001, CKI-002, TLS-003) | 2 | Many |
| A08 Software or Data Integrity Failures | 1 | 0 | Most |
| A09 Security Logging and Alerting Failures | 0 | 0 | All |
| A10 Mishandling of Exceptional Conditions | 0 (partial via DSC-002) | 0 | Most |
| **Total** | **25** | **9** | — |

---

## OWASP Web Security Testing Guide (WSTG) References

Where applicable, checks map to the OWASP WSTG v4.2:

- WSTG-CONF-04: Review Old Backup and Unreferenced Files for Sensitive Information (DSC-001)
- WSTG-CONF-07: Test HTTP Strict Transport Security (HDR-004)
- WSTG-SESS-02: Testing for Cookies Attributes (CKI-001, CKI-002, CKI-003)
- WSTG-CRYP-01: Testing for Weak Transport Layer Security (TLS-001, TLS-002, TLS-003)
- WSTG-ERRH-01: Testing for Improper Error Handling (DSC-002)
- WSTG-INFO-02: Fingerprint Web Server (HDR-007)
- WSTG-INFO-08: Fingerprint Web Application Framework (DSC-003)
