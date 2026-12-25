"""
Information disclosure and page content checks.

Checks implemented:
  DSC-001  Directory listing indicator in response body
  DSC-002  Verbose error page disclosure (stack traces, framework info)
  DSC-003  X-Powered-By / X-AspNet-Version header disclosure
  DSC-004  Mixed-content indicator (HTTP resources on HTTPS page)

Coverage notes:
- All checks are passive. They inspect response headers and body text only.
- DSC-001 uses heuristics to detect directory listing patterns. It may fire
  on custom-styled file browser pages that mimic standard server output.
- DSC-002 looks for common stack trace and framework error patterns. It will
  not detect error pages that have been styled to hide the trace.
- DSC-003 is triggered by any non-empty X-Powered-By or related disclosure
  header, even if it reveals a technology without a version.
- DSC-004 looks at the tags that load or submit to a URL. Ordinary links to
  http:// sites are not mixed content. Resources referenced from CSS are missed,
  and those added by scripts are only seen if the page was rendered.

False-positive conditions:
- DSC-001: Pages with 'Index of' in the title for legitimate reasons.
- DSC-002: Tutorials and documentation that quote error messages.

References:
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/
  https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content
  https://cwe.mitre.org/data/definitions/200.html
"""

from __future__ import annotations

import re

from zelythion.checks.base import OWASP_A02, OWASP_A04, BaseCheck, is_html_page
from zelythion.checks.csp import page_policies
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity

# Bodies are searched up to this many characters. Listings and error output
# appear early, and the limit bounds the time spent on hostile pages.
_SEARCH_WINDOW = 200_000

# Patterns indicative of a web server directory listing. They match whole titles, since a
# token that is cut in half would not be recognised and removed.
_DIR_LISTING_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Apache, nginx, lighttpd, and http-server
    re.compile(r"<(?:title|h1)>Index of /[^<]*+(?=<)", re.IGNORECASE),
    # Python and Tomcat
    re.compile(r"<title>Directory listing for \[?/[^<]*+(?=<)", re.IGNORECASE),
    # Jetty
    re.compile(r"<title>Directory: /[^<]*+(?=<)", re.IGNORECASE),
    # Express
    re.compile(r"<title>listing directory /[^<]*+(?=<)", re.IGNORECASE),
    # IIS, whose root has no parent link
    re.compile(r"<h1>[^<]{1,200} - /[^<]{0,200}</h1><hr>\s{0,10}<pre>", re.IGNORECASE),
    re.compile(r"\[To Parent Directory\]</a>", re.IGNORECASE),
    re.compile(r"<a href=\"\.\./\">\.\./</a>", re.IGNORECASE),
    re.compile(r"Parent Directory</a>", re.IGNORECASE),
)

# Where a file path begins. In JSON, the escaped line break or tab before it ends in a letter.
_PATH_START = r"(?:(?<![\w./\\-])|(?<=\\[nrt]))"
_DOTNET_METHOD = r"[\w`<>+]{1,100}(?:\.[\w`<>+\[\],]{1,100}){1,10}"

# Patterns that suggest a verbose error or stack trace is exposed. Repetition is
# bounded throughout, so that matching time stays linear in the body size. Matches
# leave out what differs on every request, since baselines compare them.
_ERROR_PATTERNS: tuple[re.Pattern[str], ...] = (
    # Python
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    # Java, Kotlin, Scala, and Groovy, also after an escaped tab in JSON
    re.compile(r"(?:\b|(?<=\\t))at [^\s()]{1,400}\([\w$]{1,100}\.(?:java|kt|scala|groovy):\d+\)"),
    # Node.js, with and without a function name
    re.compile(
        r"\bat (?:(?:async|new) ){0,2}[^\s()\"\\]{1,200}(?: \[as [^\s\]\"\\]{1,100}\])?"
        r" \([^\n()\"]{1,300}\.[cm]?[jt]s:\d+:\d+\)"
    ),
    re.compile(r"\bat (?:async )?(?:file://)?(?:/|[A-Za-z]:\\)[^\s()]{1,300}\.[cm]?[jt]s:\d+:\d+"),
    # Go. Frames of the runtime itself are the same for every error.
    re.compile(
        rf"{_PATH_START}(?![\w./-]{{0,300}}/src/runtime/)[\w./-]{{1,300}}\.go:\d+"
        r"(?= (?:\+|&#43;)0x[0-9a-f])"
    ),
    # Ruby
    re.compile(rf"{_PATH_START}[\w./-]{{1,300}}\.rb:\d+:in (?=[`']|&#39;|&#x27;)"),
    # PHP
    re.compile(
        r"(?:Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:"
        r"[^\n]{1,400}? on line (?:<b>)?\d+",
        re.IGNORECASE,
    ),
    re.compile(r"Fatal error(?:</b>)?:\s{1,10}Uncaught", re.IGNORECASE),
    # Laravel, in JSON
    re.compile(r'"file":\s?"[^"\n]{1,300}\.php",\s{0,20}"line":\s?\d+'),
    # Django debug page
    re.compile(r"Django Version:", re.IGNORECASE),
    re.compile(r"Exception Type:", re.IGNORECASE),
    # Rails
    re.compile(r"Application Trace", re.IGNORECASE),
    # ASP.NET
    re.compile(r"Server Error in '[^'\n]{0,200}' Application", re.IGNORECASE),
    re.compile(r"Stack Trace:", re.IGNORECASE),
    re.compile(r"\bat [^\s()]{1,300}\([^\n()]{0,300}\) in [^\n]{1,300}?:line \d+"),
    # Without debug symbols, only the names of the methods are left.
    re.compile(
        rf"\bat {_DOTNET_METHOD}\([^\n()]{{0,300}}\)(?=(?:\s|\\[rn]){{1,10}}at {_DOTNET_METHOD}\()"
    ),
    # Database errors
    re.compile(
        r"You have an error in your SQL syntax|syntax error at or near"
        r"|Unclosed quotation mark after the character string"
        r"|\b(?:mysqli?|pg)_\w{1,40}\(\)|\bORA-\d{5}\b|\bSQLSTATE\[|SQLiteException",
        re.IGNORECASE,
    ),
)

_ERROR_CONTENT_TYPES = ("text/html", "text/plain", "application/json", "application/problem+json")

# Response headers that disclose server-side technology.
_DISCLOSURE_HEADERS: tuple[str, ...] = (
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Drupal-Cache",
    "X-Generator",
    "X-WordPress-Theme",
)


def _first_match(patterns: tuple[re.Pattern[str], ...], text: str) -> str | None:
    window = text[:_SEARCH_WINDOW]
    for pattern in patterns:
        match = pattern.search(window)
        if match:
            return match.group(0)  # Shortened by the model, after it has removed secrets.
    return None


class DirectoryListingCheck(BaseCheck):
    check_id = "DSC-001"
    name = "Directory listing exposed"
    description = (
        "Checks whether the response body contains indicators of an enabled web server "
        "directory listing, which may expose filenames, configuration files, and backup "
        "files to unauthenticated visitors."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_body

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        matched = _first_match(_DIR_LISTING_PATTERNS, response.text)
        if matched is None:
            return []

        return [
            self._finding(
                response,
                title="Web server directory listing is enabled",
                description=(
                    f"The response at '{response.url}' contains indicators of an active web "
                    "server directory listing. When directory listing is enabled, any visitor "
                    "can browse the contents of directories that lack an index file. This may "
                    "expose backup files, configuration files, source code, credentials, and "
                    "other sensitive data."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                component="Directory listing",
                cwe_ids=[548, 200],
                summary="Response body contains directory listing indicators.",
                observed=matched,
                expected="(no directory listing in response)",
                remediation=(
                    "Disable directory listing on your web server:\n"
                    "  Apache: Add 'Options -Indexes' to the relevant Directory block.\n"
                    "  Nginx:  Add 'autoindex off;' to the relevant location block.\n"
                    "  IIS:    Disable 'Directory Browsing' in site settings.\n"
                    "Additionally, create an index file or return a 403 for directory paths."
                ),
                references=[
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/09-Test_File_Permission",
                    "https://cwe.mitre.org/data/definitions/548.html",
                ],
                false_positive_notes=(
                    "This check matches common directory listing HTML patterns. Pages that "
                    "intentionally display 'Index of' in their title will produce a "
                    "false positive. Confidence is PROBABLE; verify manually."
                ),
            )
        ]


class VerboseErrorDisclosureCheck(BaseCheck):
    check_id = "DSC-002"
    name = "Verbose error page or stack trace exposed"
    description = (
        "Checks whether the response body contains stack traces, framework debug pages, "
        "or detailed error messages that disclose internal application structure to attackers."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_body

    def run(self, response: HttpResponse) -> list[Finding]:
        # Some applications return error output with a 200 status.
        if response.status_code != 200 and response.status_code < 400:
            return []
        if not response.content_type.startswith(_ERROR_CONTENT_TYPES):
            return []
        matched = _first_match(_ERROR_PATTERNS, response.text)
        if matched is None:
            return []

        return [
            self._finding(
                response,
                title="Verbose error page or stack trace exposed",
                description=(
                    f"The response at '{response.url}' contains a verbose error message or "
                    "stack trace. Detailed error output discloses internal application structure, "
                    "file paths, library versions, and database query details. This information "
                    "significantly aids targeted exploitation of other vulnerabilities."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                component="Error handling",
                cwe_ids=[209, 200],
                summary="Response body contains stack trace or verbose error indicators.",
                observed=matched,
                expected="(generic error page with no internal details)",
                remediation=(
                    "Configure your application and framework to suppress detailed error output:\n"
                    "  Django:  Set DEBUG = False in production.\n"
                    "  Rails:   Set config.consider_all_requests_local = false.\n"
                    "  PHP:     Set display_errors = Off; log_errors = On.\n"
                    "  Express: Set NODE_ENV=production.\n"
                    "  Spring:  Configure a custom /error endpoint.\n"
                    "Return a generic error page to users while logging full details server-side."
                ),
                references=[
                    "https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/209.html",
                ],
                false_positive_notes=(
                    "Documentation pages and developer tutorials may include error message "
                    "examples in their content, triggering this check. Confidence is PROBABLE."
                ),
            )
        ]


class TechnologyDisclosureHeaderCheck(BaseCheck):
    check_id = "DSC-003"
    name = "Technology disclosed in response headers"
    description = (
        "Checks for response headers that disclose server-side technology names and versions "
        "(X-Powered-By, X-AspNet-Version, etc.), which provide attackers with a roadmap for "
        "targeted exploitation."
    )
    owasp = OWASP_A02
    detection_method = DetectionMethod.passive_header

    def run(self, response: HttpResponse) -> list[Finding]:
        return [
            self._header_finding(response, header, value)
            for header in _DISCLOSURE_HEADERS
            if (value := response.header(header)) and value != "[REDACTED]"
        ]

    def _header_finding(self, response: HttpResponse, header: str, value: str) -> Finding:
        return self._finding(
            response,
            title=f"Technology disclosed via '{header}' header",
            description=(
                f"The response includes the '{header}' header with value: "
                f"'{value}'. This header reveals the server-side technology stack, "
                "helping attackers identify known vulnerabilities specific to that "
                "version and platform."
            ),
            severity=Severity.info,
            component=header,
            cwe_ids=[200, 16],
            summary=f"'{header}' header reveals technology: '{value}'.",
            observed=f"{header}: {value}",
            expected=f"('{header}' header absent or suppressed)",
            remediation=(
                f"Configure your server to suppress or remove the '{header}' header:\n"
                "  PHP:       Set expose_php = Off in php.ini\n"
                '  ASP.NET:   httpRuntime enableVersionHeader="false"\n'
                "  IIS:       Use URL Rewrite or custom headers to remove it.\n"
                "  Node/Express: app.disable('x-powered-by') or use helmet.js\n"
                "  Generic:   Use a reverse proxy (Nginx/Caddy) to strip headers."
            ),
            references=[
                "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/08-Fingerprint_Web_Application_Framework",
                "https://cwe.mitre.org/data/definitions/200.html",
            ],
        )


class MixedContentCheck(BaseCheck):
    check_id = "DSC-004"
    name = "Mixed content on HTTPS page"
    description = (
        "Checks whether an HTTPS page loads scripts, styles, media, or frames from http:// "
        "URLs, or submits forms to them. Mixed content degrades transport security because "
        "some resources are loaded without TLS encryption."
    )
    owasp = OWASP_A04
    detection_method = DetectionMethod.passive_body

    def run(self, response: HttpResponse) -> list[Finding]:
        if not response.is_https or not is_html_page(response):
            return []
        policies = page_policies(response)
        if any("upgrade-insecure-requests" in policy.directives for policy in policies):
            return []  # Browsers rewrite these URLs to https:// before loading them.

        insecure = {
            f"<{resource.kind}> {resource.url}": None
            for resource in response.page.resources
            if resource.url.lower().startswith("http://")
        }
        if not insecure:
            return []

        return [
            self._finding(
                response,
                title="HTTPS page loads resources over plain HTTP (mixed content)",
                description=(
                    f"The HTTPS page at '{response.url}' references {len(insecure)} "
                    "resource(s) via http:// URLs. Modern browsers block or warn on mixed "
                    "content because HTTP resources are loaded without TLS protection, "
                    "allowing a network attacker to modify them in transit (e.g., inject "
                    "malicious scripts into an otherwise HTTPS page)."
                ),
                severity=Severity.medium,
                confidence=Confidence.probable,
                component="Mixed content references",
                cwe_ids=[319, 829],
                summary=f"Found {len(insecure)} HTTP resource reference(s) on HTTPS page.",
                observed="; ".join(list(insecure)[:5]),
                expected="(all resources loaded over https://)",
                remediation=(
                    "Replace all http:// references with https:// in your templates and code.\n"
                    "As a safety net, have browsers upgrade any that remain:\n"
                    "  Content-Security-Policy: upgrade-insecure-requests\n"
                    "Also configure your CDN or asset pipeline to enforce HTTPS URLs."
                ),
                references=[
                    "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",
                    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP#upgrade_insecure_requests",
                ],
                false_positive_notes=(
                    "Browsers upgrade some image, audio, and video requests to HTTPS on their "
                    "own. Confidence is PROBABLE; verify in the browser's developer tools."
                ),
            )
        ]


ALL_DISCLOSURE_CHECKS: list[BaseCheck] = [
    DirectoryListingCheck(),
    VerboseErrorDisclosureCheck(),
    TechnologyDisclosureHeaderCheck(),
    MixedContentCheck(),
]
