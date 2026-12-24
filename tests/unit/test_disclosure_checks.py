"""
Unit tests for information disclosure checks (DSC-001 through DSC-004).

All tests use mock HttpResponse objects — no network requests are made.
Tests verify:
  - Checks fire on vulnerable responses.
  - Checks do not fire on safe/clean responses.
  - Severity, confidence, and OWASP mappings are correct.
  - Body heuristics work on representative payloads.
  - False-positive notes are present on heuristic checks.
"""

from __future__ import annotations

import pytest

from zelythion.checks.disclosure import (
    DirectoryListingCheck,
    MixedContentCheck,
    TechnologyDisclosureHeaderCheck,
    VerboseErrorDisclosureCheck,
)
from zelythion.checks.integrity import MissingSubresourceIntegrityCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, Finding, Severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_response(
    url: str = "https://example.com/",
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: bytes = b"<html><body>Normal page</body></html>",
) -> HttpResponse:
    base_headers = {"content-type": "text/html; charset=utf-8"}
    if headers:
        base_headers.update(headers)
    return HttpResponse(
        url=url,
        status_code=status,
        headers={k.lower(): v for k, v in base_headers.items()},
        body=body,
        elapsed_ms=50.0,
    )


# ---------------------------------------------------------------------------
# DSC-001 — Directory listing
# ---------------------------------------------------------------------------


class TestDirectoryListingCheck:
    def setup_method(self) -> None:
        self.check = DirectoryListingCheck()

    def test_fires_on_apache_index(self) -> None:
        body = b"""
        <html><head><title>Index of /uploads</title></head>
        <body><h1>Index of /uploads</h1>
        <pre><a href="../">../</a></pre>
        </body></html>
        """
        resp = _make_response(body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "DSC-001"
        assert findings[0].severity == Severity.medium
        assert findings[0].confidence == Confidence.probable

    def test_fires_on_parent_directory_link(self) -> None:
        body = b'<a href="../">../</a> <a href="Parent Directory">Parent Directory</a>'
        resp = _make_response(body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1

    @pytest.mark.parametrize(
        "body",
        [
            "<title>Directory listing for /files/</title>",  # Python
            "<title>Directory Listing For [/files/]</title>",  # Tomcat
            "<title>Directory: /files/</title>",  # Jetty
            "<title>listing directory /files</title>",  # Express
            '<A HREF="/">[To Parent Directory]</A><br>',  # IIS
            "<H1>localhost - /</H1><hr>\r\n\r\n<pre>",  # IIS, at the root
        ],
    )
    def test_fires_on_other_servers(self, body: str) -> None:
        assert len(self.check.run(_make_response(body=body.encode()))) == 1

    @pytest.mark.parametrize("title", ["Business Directory", "Directory: our members"])
    def test_no_finding_on_other_directories(self, title: str) -> None:
        body = f"<title>{title}</title><h1>Listing directory for staff</h1>"
        assert self.check.run(_make_response(body=body.encode())) == []

    def test_no_finding_on_normal_page(self) -> None:
        resp = _make_response()
        assert self.check.run(resp) == []

    def test_no_finding_on_404(self) -> None:
        body = b"<html><title>Index of /</title></html>"
        resp = _make_response(status=404, body=body)
        assert self.check.run(resp) == []

    def test_no_finding_on_json_response(self) -> None:
        resp = _make_response(
            headers={"content-type": "application/json"},
            body=b'{"error": "Index of missing resources"}',
        )
        assert self.check.run(resp) == []

    def test_has_false_positive_notes(self) -> None:
        body = b"<html><title>Index of /</title><a href='../'>../</a></html>"
        resp = _make_response(body=body)
        findings = self.check.run(resp)
        assert findings[0].false_positive_notes is not None

    def test_owasp_a02_mapped(self) -> None:
        body = b"<html><title>Index of /</title><a href='../'>../</a></html>"
        resp = _make_response(body=body)
        findings = self.check.run(resp)
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A02"


# ---------------------------------------------------------------------------
# DSC-002 — Verbose error disclosure
# ---------------------------------------------------------------------------


class TestVerboseErrorDisclosureCheck:
    def setup_method(self) -> None:
        self.check = VerboseErrorDisclosureCheck()

    def test_fires_on_python_traceback(self) -> None:
        body = b"""
        <html><body>
        <h1>Internal Server Error</h1>
        Traceback (most recent call last):
          File "/app/views.py", line 42, in get_user
            return db.query(User).filter_by(id=user_id).one()
        sqlalchemy.orm.exc.NoResultFound: No row was found
        </body></html>
        """
        resp = _make_response(status=500, body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "DSC-002"
        assert findings[0].severity == Severity.medium

    def test_fires_on_django_debug_page(self) -> None:
        body = b"""
        <html><body>
        <h1>Django Version: 4.2.7</h1>
        <h2>Exception Type: ValueError</h2>
        </body></html>
        """
        resp = _make_response(status=500, body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_fires_on_php_fatal_error(self) -> None:
        body = b"""
        <br><b>Fatal error</b>: Uncaught TypeError: ... in /var/www/html/app.php:127
        Stack trace: #0 /var/www/html/index.php(10): require()
        """
        resp = _make_response(status=200, body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_fires_on_sql_error(self) -> None:
        body = (
            b"<html>You have an error in your SQL syntax; "
            b"ORA-00942: table or view does not exist</html>"
        )
        resp = _make_response(status=200, body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1

    @pytest.mark.parametrize(
        ("body", "observed"),
        [
            ("\tat java.base/java.lang.Thread.run(Thread.java:829)", None),
            ("\tat com.acme.AppKt.main(App.kt:12)", None),
            ("<pre>Error: x<br> &nbsp;at /app/index.js:3:9</pre>", "at /app/index.js:3:9"),
            ("    at file:///app/index.mjs:3:9", None),
            ("    at run (/app/src/a.ts:3:9)", None),
            ("goroutine 18 [running]:\nmain.f(0xc0)\n\t/app/main.go:12 +0x1d", "/app/main.go:12"),
            ("/app/a.rb:12:in `run': boom (RuntimeError)", "/app/a.rb:12:in "),
            ("/app/a.rb:12:in &#39;Integer#/&#39;: divided by 0", "/app/a.rb:12:in "),
            ("   at Acme.Home.Index(Int32 id) in /src/Home.cs:line 12", None),
            ('{"exception":"X","file":"\\/var\\/www\\/A.php","line":12}', None),
            ("  at Acme.Home.Index(Int32 id)\r\n   at Acme.Program.Main()", None),
            ("    at async file:///app/index.mjs:3:9", None),
            ("    at Layer.handle [as handle_request] (/app/layer.js:95:5)", None),
            ("\t/go/src/runtime/debug/stack.go:26 +0x5e\n\t/app/a.go:3 &#43;0x1", "/app/a.go:3"),
            # Text before the trace, and escaped line breaks in JSON
            ('"Failed at 17 id","stack":"x\\n at run (/a.js:3:9)"', "at run (/a.js:3:9)"),
            (
                "Failed at 10:01 for 7   at A.B(Int32 id) in /H.cs:line 12",
                "at A.B(Int32 id) in /H.cs:line 12",
            ),
            ('"x\\n\\t/app/main.go:12 +0x1d"', "/app/main.go:12"),
            ('"x\\n/app/a.rb:12:in `run\'"', "/app/a.rb:12:in "),
            ('ERROR: syntax error at or near "x"', None),
        ],
    )
    def test_fires_on_other_platforms(self, body: str, observed: str | None) -> None:
        (finding,) = self.check.run(_make_response(status=500, body=body.encode()))
        value = finding.evidence.observed_value
        assert value == observed if observed else value and value in body

    def test_fires_on_problem_details(self) -> None:
        resp = _make_response(
            status=500,
            headers={"content-type": "application/problem+json"},
            body=b'{"trace": "X\\n\\tat com.acme.A.b(A.java:3)"}',
        )
        assert len(self.check.run(resp)) == 1

    @pytest.mark.parametrize(
        "body",
        [
            "Open at /menu 10:30:00, at home.js",
            "See main.go:12 and app.rb:12 in the repository",
            '{"file": "a.php", "size": 12}',
            "Meet at Joe's (upstairs) in line 12",
            "Meet at Joe's (upstairs) at noon, or at example.com (online)",
        ],
    )
    def test_no_finding_on_similar_text(self, body: str) -> None:
        assert self.check.run(_make_response(body=body.encode())) == []

    def test_no_finding_on_generic_500(self) -> None:
        body = (
            b"<html><body><h1>500 Internal Server Error</h1>"
            b"<p>Something went wrong.</p></body></html>"
        )
        resp = _make_response(status=500, body=body)
        assert self.check.run(resp) == []

    def test_no_finding_on_normal_page(self) -> None:
        resp = _make_response()
        assert self.check.run(resp) == []

    def test_no_finding_on_json_response(self) -> None:
        resp = _make_response(
            headers={"content-type": "application/json"},
            body=b'{"error": "Traceback not found"}',
        )
        assert self.check.run(resp) == []

    def test_has_false_positive_notes(self) -> None:
        body = b"<html>Traceback (most recent call last): ValueError</html>"
        resp = _make_response(status=500, body=body)
        findings = self.check.run(resp)
        assert findings[0].false_positive_notes is not None


# ---------------------------------------------------------------------------
# DSC-003 — Technology disclosure headers
# ---------------------------------------------------------------------------


class TestTechnologyDisclosureHeaderCheck:
    def setup_method(self) -> None:
        self.check = TechnologyDisclosureHeaderCheck()

    def test_fires_on_x_powered_by(self) -> None:
        resp = _make_response(headers={"x-powered-by": "PHP/8.1.0"})
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "DSC-003"
        assert findings[0].severity == Severity.info
        assert findings[0].confidence == Confidence.confirmed

    def test_fires_on_aspnet_version(self) -> None:
        resp = _make_response(headers={"x-aspnet-version": "4.0.30319"})
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_fires_on_x_generator(self) -> None:
        resp = _make_response(headers={"x-generator": "Drupal 9 (https://www.drupal.org)"})
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_multiple_disclosure_headers_produce_multiple_findings(self) -> None:
        resp = _make_response(
            headers={
                "x-powered-by": "PHP/8.1.0",
                "x-aspnet-version": "4.0.30319",
            }
        )
        findings = self.check.run(resp)
        assert len(findings) == 2

    def test_no_finding_without_disclosure_headers(self) -> None:
        resp = _make_response()
        assert self.check.run(resp) == []

    def test_no_finding_when_header_is_redacted(self) -> None:
        resp = _make_response(headers={"x-powered-by": "[REDACTED]"})
        assert self.check.run(resp) == []

    def test_finding_includes_header_value_in_evidence(self) -> None:
        resp = _make_response(headers={"x-powered-by": "Express"})
        findings = self.check.run(resp)
        assert findings[0].evidence.observed_value is not None
        assert "Express" in findings[0].evidence.observed_value

    def test_owasp_a02_mapped(self) -> None:
        resp = _make_response(headers={"x-powered-by": "ASP.NET"})
        findings = self.check.run(resp)
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A02"


# ---------------------------------------------------------------------------
# DSC-004 — Mixed content
# ---------------------------------------------------------------------------


class TestMixedContentCheck:
    def setup_method(self) -> None:
        self.check = MixedContentCheck()

    def test_fires_on_http_script_src(self) -> None:
        body = b'<html><body><script src="http://cdn.example.com/js/app.js"></script></body></html>'
        resp = _make_response(url="https://example.com/", body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1
        assert findings[0].check_id == "DSC-004"
        assert findings[0].severity == Severity.medium
        assert findings[0].confidence == Confidence.probable

    def test_fires_on_http_img_src(self) -> None:
        body = b'<html><body><img src="http://images.example.com/logo.png"></body></html>'
        resp = _make_response(url="https://example.com/", body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_fires_on_http_form_action(self) -> None:
        body = b'<html><body><form action="http://example.com/submit" method="post"></body></html>'
        resp = _make_response(url="https://example.com/", body=body)
        findings = self.check.run(resp)
        assert len(findings) == 1

    def test_no_finding_on_https_resources(self) -> None:
        body = b'<html><body><script src="https://cdn.example.com/app.js"></script></body></html>'
        resp = _make_response(url="https://example.com/", body=body)
        assert self.check.run(resp) == []

    def test_no_finding_on_http_page(self) -> None:
        body = b'<html><body><script src="http://example.com/app.js"></script></body></html>'
        resp = _make_response(url="http://example.com/", body=body)
        assert self.check.run(resp) == []

    def test_no_finding_on_json_response(self) -> None:
        resp = _make_response(
            url="https://example.com/api",
            headers={"content-type": "application/json"},
            body=b'{"url": "http://example.com/resource"}',
        )
        assert self.check.run(resp) == []

    def test_no_finding_on_https_404(self) -> None:
        body = b'<html><body><img src="http://example.com/img.jpg"></body></html>'
        resp = _make_response(url="https://example.com/missing", status=404, body=body)
        assert self.check.run(resp) == []

    def test_has_false_positive_notes(self) -> None:
        body = b'<html><body><script src="http://cdn.example.com/lib.js"></script></body></html>'
        resp = _make_response(url="https://example.com/", body=body)
        findings = self.check.run(resp)
        assert findings[0].false_positive_notes is not None

    def test_owasp_a04_mapped(self) -> None:
        body = b'<html><body><img src="http://example.com/img.png"></body></html>'
        resp = _make_response(url="https://example.com/", body=body)
        findings = self.check.run(resp)
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A04"

    def test_ordinary_http_links_are_not_mixed_content(self) -> None:
        body = b'<html><a href="http://other.example/">A site without HTTPS</a></html>'
        assert self.check.run(_make_response(body=body)) == []

    def test_markup_quoted_in_text_is_not_mixed_content(self) -> None:
        body = b"<pre>&lt;img src=&quot;http://a.example/x.png&quot;&gt;</pre>"
        assert self.check.run(_make_response(body=body)) == []

    def test_upgrade_insecure_requests_accepted(self) -> None:
        resp = _make_response(
            headers={"content-security-policy": "upgrade-insecure-requests"},
            body=b'<img src="http://a.example/x.png">',
        )
        assert self.check.run(resp) == []

    def test_upgrade_in_a_meta_tag_accepted(self) -> None:
        tag = b'<meta http-equiv="Content-Security-Policy" content="upgrade-insecure-requests">'
        resp = _make_response(body=tag + b'<img src="http://a.example/x.png">')
        assert self.check.run(resp) == []

    def test_all_resources_counted(self) -> None:
        body = b"".join(b'<img src="http://a.example/%d.png">' % n for n in range(12))
        findings = self.check.run(_make_response(body=body))
        assert "Found 12" in findings[0].evidence.summary


# ---------------------------------------------------------------------------
# DSC-002: patterns for real framework output
# ---------------------------------------------------------------------------


class TestErrorPatterns:
    @pytest.mark.parametrize(
        "text",
        [
            "at com.acme.shop.CartService.total(CartService.java:88)",
            "    at Layer.handle (/srv/app/node_modules/express/lib/router/layer.js:95:5)",
            "<b>Warning</b>:  Undefined variable $x in <b>/var/www/i.php</b> on line <b>3</b>",
            "<b>Fatal error</b>:  Uncaught TypeError: boom",
            "Server Error in '/Shop' Application.",
            "SQLSTATE[42S02]: Base table or view not found",
            "ORA-00942: table or view does not exist",
        ],
    )
    def test_detected(self, text: str) -> None:
        response = _make_response(status=500, body=text.encode())
        assert len(VerboseErrorDisclosureCheck().run(response)) == 1

    @pytest.mark.parametrize(
        "text",
        [
            "Learn SQL syntax in ten easy lessons",
            "Warning: contents may be hot",
            "Meet us at the office (building 4)",
        ],
    )
    def test_ordinary_prose_ignored(self, text: str) -> None:
        assert VerboseErrorDisclosureCheck().run(_make_response(body=text.encode())) == []

    @pytest.mark.parametrize("content_type", ["text/plain", "application/json; charset=utf-8"])
    def test_non_html_error_output_detected(self, content_type: str) -> None:
        response = _make_response(
            status=422,
            headers={"content-type": content_type},
            body=b"Traceback (most recent call last)",
        )
        assert len(VerboseErrorDisclosureCheck().run(response)) == 1


# ---------------------------------------------------------------------------
# SRI-001: Subresource integrity
# ---------------------------------------------------------------------------


class TestMissingSubresourceIntegrityCheck:
    def _run(self, body: str) -> list[Finding]:
        return MissingSubresourceIntegrityCheck().run(_make_response(body=body.encode()))

    def test_third_party_resources_grouped_by_host(self) -> None:
        findings = self._run(
            '<script src="https://cdn.example/a.js"></script>'
            '<script src="//cdn.example/b.js"></script>'
            '<link rel="stylesheet" href="https://fonts.example/c.css">'
        )
        assert [f.affected_component for f in findings] == [
            "External host: cdn.example",
            "External host: fonts.example",
        ]
        assert "https://cdn.example/b.js" in findings[0].evidence.summary
        assert findings[0].owasp is not None
        assert findings[0].owasp.category_id == "A08"

    def test_relative_urls_resolved_against_the_base_element(self) -> None:
        findings = self._run('<base href="https://cdn.example/"><script src="/a.js"></script>')
        assert [f.affected_component for f in findings] == ["External host: cdn.example"]

    @pytest.mark.parametrize(
        "body",
        [
            '<script src="/local.js"></script>',
            '<script src="https://example.com/local.js"></script>',
            '<script src="https://cdn.example/a.js" integrity="sha384-abc"></script>',
            '<img src="https://cdn.example/a.png">',
            '<script src="data:text/javascript,1"></script>',
            '<script src="https://[broken/a.js"></script>',
            "<script>inline()</script>",
        ],
    )
    def test_no_finding(self, body: str) -> None:
        assert self._run(body) == []
