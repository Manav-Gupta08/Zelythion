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
| AUTH-001 | Authentication bypass probe | Active | 401/403 → 200 on restricted resource | Requires authenticated baseline | 📋 |
| — | Insecure direct object reference | Active | Enumerable IDs returning 200 | Needs authenticated session | 📋 |
| — | Path traversal | Active | Escaped path in response or 200 on ../../ | Needs active probe | 📋 |

**Black-box limit:** Authorization decisions are server-side. Whether a user can access a resource
depends on session state not available to a passive scanner.

---

## A02 — Security Misconfiguration

| Check ID | Description | Mode | Confidence | CWE | Status |
|----------|-------------|------|-----------|-----|--------|
| HDR-001 | Missing Content-Security-Policy | Passive | Confirmed | CWE-693, CWE-1021 | ✅ |
| HDR-002 | Missing X-Content-Type-Options | Passive | Confirmed | CWE-693 | ✅ |
| HDR-003 | Missing X-Frame-Options / frame-ancestors | Passive | Confirmed | CWE-1021 | ✅ |
| HDR-005 | Missing Referrer-Policy | Passive | Confirmed | CWE-116 | ✅ |
| HDR-006 | Missing Permissions-Policy | Passive | Confirmed | CWE-693 | ✅ |
| HDR-007 | Server software version disclosure | Passive | Confirmed | CWE-200 | ✅ |
| CKI-001 | Cookie missing Secure flag | Passive | Confirmed | CWE-614, CWE-311 | ✅ |
| CKI-002 | Cookie missing HttpOnly flag | Passive | Confirmed | CWE-1004, CWE-79 | ✅ |
| CKI-003 | Cookie missing/weak SameSite attribute | Passive | Confirmed | CWE-352, CWE-1275 | ✅ |
| DSC-001 | Directory listing exposed | Passive | Probable | CWE-548, CWE-200 | ✅ |
| DSC-002 | Verbose error page / stack trace | Passive | Probable | CWE-209, CWE-200 | ✅ |
| DSC-003 | X-Powered-By / technology disclosure headers | Passive | Confirmed | CWE-200, CWE-16 | ✅ |

---

## A03 — Software and Data Integrity Failures

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| — | Subresource Integrity (SRI) missing on external scripts | Passive | Can be detected on HTML pages | 📋 |
| — | Dependency manifest analysis | Configuration | Requires access to package.json / requirements.txt | 📋 |

---

## A04 — Cryptographic Failures

| Check ID | Description | Mode | Confidence | CWE | Status |
|----------|-------------|------|-----------|-----|--------|
| HDR-004 | Missing Strict-Transport-Security (HSTS) | Passive | Confirmed | CWE-319, CWE-523 | ✅ |
| TLS-001 | Target accessible over plain HTTP | Passive | Confirmed | CWE-319, CWE-311 | ✅ |
| TLS-002 | HTTP URL does not redirect to HTTPS | Passive | Confirmed | CWE-319 | ✅ |
| TLS-003 | Sensitive path (login, admin, payment) served over HTTP | Passive | Probable | CWE-319, CWE-311, CWE-522 | ✅ |
| DSC-004 | Mixed content — HTTP resources on HTTPS page | Passive | Probable | CWE-319, CWE-829 | ✅ |
| TLS-004 | Certificate validity / expiry | Passive | Confirmed | CWE-295 | 📋 |
| TLS-005 | Certificate hostname mismatch | Passive | Confirmed | CWE-297 | 📋 |

**Black-box limit:** Cipher suite selection, protocol version (TLS 1.0/1.1/1.2/1.3), and
certificate chain validation require direct TLS inspection not performed in the current
passive phase. Use `ssllabs.com` or `testssl.sh` for deep TLS analysis.

---

## A05 — Injection

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| INJ-001 | Reflected XSS indicator (passive body scan) | Passive | Heuristic only; active probe needed for confirmation | 📋 |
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

## A07 — Identification and Authentication Failures

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| CKI-001 | Cookie missing Secure flag (session exposure) | Passive | Confirmed when HTTPS target sets insecure cookies | ✅ |
| CKI-002 | Cookie missing HttpOnly (XSS session theft) | Passive | Observed, not confirmed exploitable | ✅ |
| AUTH-001 | Authentication bypass | Active | Requires active probe + configured credentials | 📋 |
| AUTH-002 | Weak session ID entropy | Passive | Requires collecting multiple session IDs | 📋 |
| AUTH-003 | Login page without HTTPS | Passive | Covered partially by TLS-003 | 🔶 |

---

## A08 — Software and Data Integrity Failures

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| — | Subresource Integrity (SRI) missing | Passive | Detectable from HTML | 📋 |
| — | Unsigned software update endpoints | Configuration | Out of scope for HTTP scan | ❌ |

---

## A09 — Security Logging and Monitoring Failures

**Black-box limit:** Whether security events are being logged cannot be determined from
external HTTP scanning. Internal audit trail verification requires access to application
logs or monitoring infrastructure.

---

## A10 — Server-Side Request Forgery (SSRF)

| Check ID | Description | Mode | Limitations | Status |
|----------|-------------|------|-------------|--------|
| — | SSRF via URL parameter probe | Active | Requires out-of-band callback or specific error response | 📋 |

Note: Zelythion itself implements SSRF protection in its scope validator and HTTP client
to prevent the scanner from being used as an SSRF vector against internal infrastructure.

---

## Coverage Summary

| Category | Implemented Checks | Planned | Not Achievable (Black-box) |
|----------|-------------------|---------|---------------------------|
| A01 Broken Access Control | 0 | 3 | Many |
| A02 Security Misconfiguration | 12 | 0 | Few |
| A03 Software/Data Integrity | 0 | 2 | Few |
| A04 Cryptographic Failures | 5 | 2 | TLS internals |
| A05 Injection | 0 | 3 | Many |
| A06 Insecure Design | 0 | 0 | Most |
| A07 Auth Failures | 2 (via cookie) | 3 | Many |
| A08 Integrity Failures | 0 | 1 | Most |
| A09 Logging Failures | 0 | 0 | All |
| A10 SSRF | 0 | 1 | Most |
| **Total** | **17** | **15** | — |

---

## OWASP Web Security Testing Guide (WSTG) References

Where applicable, checks map to the OWASP WSTG v4.2:

- WSTG-CONF-05: Enumerate Infrastructure and Application Admin Interfaces (DSC-001)
- WSTG-CONF-07: Test HTTP Strict Transport Security (HDR-004)
- WSTG-CONF-08: Test RIA Cross Domain Policy
- WSTG-SESS-02: Testing for Cookies Attributes (CKI-001, CKI-002, CKI-003)
- WSTG-CRYP-01: Testing for Weak Transport Layer Security (TLS-001, TLS-002, TLS-003)
- WSTG-ERRH-01: Testing for Improper Error Handling (DSC-002)
- WSTG-INFO-02: Fingerprint Web Server (HDR-007)
- WSTG-INFO-08: Fingerprint Web Application Framework (DSC-003)
