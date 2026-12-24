"""
Zelythion HTML report generation.

Produces a self-contained, single-file HTML report from a ScanResult.

Security requirements for this module:
- ALL user-controlled or target-controlled content (URLs, header values, finding
  titles, descriptions, evidence) MUST be HTML-escaped before insertion into the
  template. This module is a high-risk injection surface because it embeds data
  from scanned targets directly into HTML output.
- No inline JavaScript that evaluates target-controlled data.
- No iframes or object elements.
- CSS is self-contained — no external font or stylesheet CDN requests that could
  leak report metadata to third parties.
- Secrets are redacted by the finding models on construction, before anything
  reaches this module.
- A Content-Security-Policy in the report blocks scripts and network requests,
  as a second line of defence should any escaping ever be missed.

Design decisions:
- Single-file output: the report is entirely self-contained (no external
  dependencies) so it can be attached to tickets or stored offline.
- Findings are sorted by severity (critical→info) then check_id.
- The report includes a disclaimer that absence of findings is not proof of
  security.
- All timestamps are UTC.
"""

from __future__ import annotations

import html
import re
from datetime import datetime
from typing import Any

from zelythion import __version__
from zelythion.models import (
    BaselineComparison,
    DetectionMethod,
    Finding,
    OWASPMapping,
    ScanResult,
    ScanStatus,
    Severity,
)
from zelythion.utils import redact_url_query_params

# Increment when the HTML schema changes significantly.
REPORT_SCHEMA_VERSION = "1.0"

_STATUS_LABEL: dict[ScanStatus, str] = {
    ScanStatus.complete: "Complete",
    ScanStatus.timed_out: "Timed out (partial results)",
    ScanStatus.cancelled: "Cancelled (partial results)",
    ScanStatus.login_failed: "Login failed",
    ScanStatus.failed: "Failed",
}

_REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

# URLs listed per finding before the rest are summarised as a count.
_MAX_LISTED_URLS = 50


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def generate_html_report(result: ScanResult) -> str:
    """
    Serialise a ScanResult to a self-contained HTML string.

    All embedded content from the scan target is HTML-escaped.
    The output contains no external HTTP dependencies.

    Args:
        result: The completed scan result.

    Returns:
        Complete HTML document as a string.
    """
    return _render_report(result)


def generate_html_report_to_file(result: ScanResult, path: str) -> None:
    """
    Write an HTML report to a file.

    Args:
        result: The completed scan result.
        path: Destination file path.

    Raises:
        OSError: If the file cannot be written.
    """
    content = generate_html_report(result)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _e(value: Any) -> str:
    """HTML-escape a value. Always returns a safe string."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _fmt_dt(dt: datetime | None) -> str:
    if dt is None:
        return "—"
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def _fmt_duration(seconds: float) -> str:
    if round(seconds, 1) < 60:
        return f"{seconds:.1f}s"
    minutes, remainder = divmod(round(seconds), 60)
    return f"{minutes}m {remainder}s"


def _fmt_detection_method(method: DetectionMethod) -> str:
    return method.value.replace("_", " ").title().replace("Tls", "TLS")


def _severity_badge(severity: Severity) -> str:
    return f'<span class="badge sev-{severity.value}">{severity.value.upper()}</span>'


def _render_owasp(owasp: OWASPMapping | None) -> str:
    if owasp is None:
        return "—"
    return f"{_e(owasp.category_id)}: {_e(owasp.category_name)} ({_e(owasp.edition)})"


def _render_cwe_list(cwe_ids: list[int]) -> str:
    if not cwe_ids:
        return "—"
    links = []
    for cid in cwe_ids:
        url = f"https://cwe.mitre.org/data/definitions/{cid}.html"
        links.append(f'<a href="{_e(url)}" target="_blank" rel="noopener">CWE-{_e(str(cid))}</a>')
    return ", ".join(links)


def _render_references(refs: list[str]) -> str:
    if not refs:
        return "—"
    items = []
    for ref in refs:
        # Only render http/https references as clickable links.
        if re.match(r"^https?://", ref):
            items.append(f'<a href="{_e(ref)}" target="_blank" rel="noopener">{_e(ref)}</a>')
        else:
            items.append(_e(ref))
    return "<br>".join(items)


def _render_additional_urls(urls: list[str]) -> str:
    if not urls:
        return ""
    items = "".join(
        f"<li><code>{_e(redact_url_query_params(url))}</code></li>"
        for url in urls[:_MAX_LISTED_URLS]
    )
    if len(urls) > _MAX_LISTED_URLS:
        items += f"<li>and {len(urls) - _MAX_LISTED_URLS} more</li>"
    return f"""
            <details class="finding-section">
                <summary>Also affects {len(urls)} other page(s)</summary>
                <ul class="url-list">{items}</ul>
            </details>"""


def _render_novelty(f: Finding, baseline: BaselineComparison | None) -> str:
    if baseline is None:
        return ""
    label = "New" if f.id in baseline.new_urls else "Known"
    return f'<span class="badge {label.lower()}-badge">{label}</span>'


def _render_baseline(baseline: BaselineComparison, total: int) -> str:
    new = len(baseline.new_urls)
    items = "".join(
        f"<li>{_severity_badge(f.severity)} {_e(f.check_id)} {_e(f.title)}: "
        f"<code>{_e(redact_url_query_params(f.urls[0]))}</code>"
        f"{f' and {len(f.urls) - 1} more page(s)' if len(f.urls) > 1 else ''}</li>"
        for f in baseline.resolved
    )
    resolved = f"<p>No longer found:</p><ul class='url-list'>{items}</ul>" if items else ""
    return f"""
        <section class="report-section" id="baseline">
            <h2>Compared With the Scan of {_fmt_dt(baseline.started_at)}</h2>
            <p>{new} new finding(s), {total - new} known, {len(baseline.resolved)} no longer
            found, {baseline.unchecked} on pages that were not checked again.</p>
            {resolved}
        </section>"""


def _render_finding_card(f: Finding, index: int, baseline: BaselineComparison | None) -> str:
    safe_url = _e(redact_url_query_params(f.affected_url))
    evidence = f.evidence

    # Evidence section.
    ev_rows = []
    if evidence.observed_value:
        ev_rows.append(
            f"<tr><th>Observed</th><td><code>{_e(evidence.observed_value)}</code></td></tr>"
        )
    if evidence.expected_value:
        ev_rows.append(
            f"<tr><th>Expected</th><td><code>{_e(evidence.expected_value)}</code></td></tr>"
        )
    if evidence.http:
        ev_rows.append(
            f"<tr><th>Request URL</th>"
            f"<td><code>{_e(redact_url_query_params(evidence.http.url))}</code></td></tr>"
        )
        ev_rows.append(
            f"<tr><th>Status Code</th>"
            f"<td><code>{_e(str(evidence.http.status_code))}</code></td></tr>"
        )
        if evidence.http.response_time_ms is not None:
            ev_rows.append(
                f"<tr><th>Response Time</th>"
                f"<td>{_e(f'{evidence.http.response_time_ms:.1f}ms')}</td></tr>"
            )

    evidence_html = (
        '<table class="evidence-table"><tbody>' + "".join(ev_rows) + "</tbody></table>"
        if ev_rows
        else "<p>No HTTP evidence recorded.</p>"
    )

    fp_note = ""
    if f.false_positive_notes:
        fp_note = f"""
        <div class="fp-note">
            <strong>⚠ False-Positive Note:</strong> {_e(f.false_positive_notes)}
        </div>"""

    comp_html = ""
    if f.affected_component:
        comp_html = (
            f'<span class="meta-item">Component: <code>{_e(f.affected_component)}</code></span>'
        )

    return f"""
    <div class="finding-card sev-{f.severity.value}-border" id="finding-{index}">
        <div class="finding-header">
            <div class="finding-title-row">
                {_severity_badge(f.severity)}
                <span class="badge conf-badge">{_e(f.confidence.value.title())}</span>
                {_render_novelty(f, baseline)}
                <span class="finding-check-id">{_e(f.check_id)}</span>
                <h3 class="finding-title">{_e(f.title)}</h3>
            </div>
            <div class="finding-meta">
                <span class="meta-item">URL: <code>{safe_url}</code></span>
                {comp_html}
            </div>
        </div>

        <div class="finding-body">
            <div class="finding-section">
                <h4>Description</h4>
                <p>{_e(f.description)}</p>
            </div>

            <div class="finding-section">
                <h4>Evidence</h4>
                <p class="evidence-summary">{_e(evidence.summary)}</p>
                {evidence_html}
            </div>
            {_render_additional_urls(f.additional_urls)}

            <div class="finding-section">
                <h4>Remediation</h4>
                <pre class="remediation-block">{_e(f.remediation)}</pre>
            </div>

            <div class="finding-section finding-details-grid">
                <div>
                    <h4>OWASP</h4>
                    <p>{_render_owasp(f.owasp)}</p>
                </div>
                <div>
                    <h4>CWE</h4>
                    <p>{_render_cwe_list(f.cwe_ids)}</p>
                </div>
                <div>
                    <h4>Detection Method</h4>
                    <p>{_e(_fmt_detection_method(f.detection_method))}</p>
                </div>
            </div>

            <div class="finding-section">
                <h4>References</h4>
                <p>{_render_references(f.references)}</p>
            </div>
            {fp_note}
        </div>
    </div>"""


def _render_summary_row(severity: str, count: int) -> str:
    if count == 0:
        return f'<tr><td class="sev-label">{severity.title()}</td><td>0</td></tr>'
    return (
        f'<tr class="sev-{severity}-row">'
        f'<td class="sev-label">{severity.title()}</td>'
        f"<td><strong>{count}</strong></td>"
        f"</tr>"
    )


def _render_findings(result: ScanResult) -> str:
    if result.findings:
        return "\n".join(
            _render_finding_card(finding, index, result.baseline)
            for index, finding in enumerate(result.sorted_findings())
        )
    if result.status == ScanStatus.failed:
        return (
            '<div class="no-findings scan-failed">'
            "<p>No page could be retrieved, so nothing was assessed.</p></div>"
        )
    return '<div class="no-findings"><p>✓ No findings detected.</p></div>'


def _render_report(result: ScanResult) -> str:
    counts = result.summary_counts()
    total = len(result.findings)
    safe_target = _e(redact_url_query_params(result.target))
    findings_html = _render_findings(result)

    baseline_html = _render_baseline(result.baseline, total) if result.baseline else ""

    errors_html = ""
    if result.errors:
        error_items = "\n".join(f"<li>{_e(e)}</li>" for e in result.errors)
        errors_html = f"""
        <section class="report-section" id="errors">
            <h2>Scan Errors</h2>
            <ul class="error-list">{error_items}</ul>
        </section>"""

    limitations_html = ""
    if result.coverage_limitations:
        lim_items = "\n".join(f"<li>{_e(lim)}</li>" for lim in result.coverage_limitations)
        limitations_html = f"""
        <section class="report-section" id="limitations">
            <h2>Coverage Limitations</h2>
            <ul class="limitations-list">{lim_items}</ul>
        </section>"""

    summary_rows = "\n".join(
        _render_summary_row(severity, count) for severity, count in counts.items()
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <meta name="referrer" content="no-referrer">
    <meta http-equiv="Content-Security-Policy" content="{_REPORT_CSP}">
    <title>Zelythion Scan Report — {safe_target}</title>
    <style>
        *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI",
                Roboto, "Helvetica Neue", Arial, sans-serif;
            font-size: 14px;
            line-height: 1.6;
            color: #1a1a2e;
            background: #f4f6fa;
        }}
        a {{ color: #2563eb; text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
        code {{
            background: #eef2f7;
            padding: 1px 5px;
            border-radius: 3px;
            font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, monospace;
            font-size: 13px;
            word-break: break-all;
        }}
        pre {{ white-space: pre-wrap; word-break: break-word; }}

        /* Layout */
        .report-header {{
            background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
            color: white;
            padding: 32px 40px;
        }}
        .header-brand {{
            font-size: 13px;
            opacity: 0.6;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            margin-bottom: 8px;
        }}
        .header-title {{ font-size: 24px; font-weight: 700; margin-bottom: 4px; }}
        .header-target {{ font-size: 14px; opacity: 0.75; word-break: break-all; }}
        .header-meta {{ display: flex; gap: 24px; margin-top: 20px; flex-wrap: wrap; }}
        .header-meta-item {{ font-size: 12px; }}
        .header-meta-item .label {{ opacity: 0.6; display: block; }}
        .header-meta-item .value {{ font-weight: 600; }}

        .report-container {{ max-width: 1100px; margin: 0 auto; padding: 32px 24px; }}
        .report-section {{ margin-bottom: 40px; }}
        .report-section h2 {{
            font-size: 18px;
            font-weight: 700;
            color: #0f172a;
            margin-bottom: 16px;
            padding-bottom: 8px;
            border-bottom: 2px solid #e2e8f0;
        }}

        /* Summary */
        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .summary-card {{
            background: white;
            border-radius: 8px;
            padding: 20px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.08);
            text-align: center;
        }}
        .summary-card .count {{ font-size: 36px; font-weight: 800; }}
        .summary-card .label {{
            font-size: 12px;
            color: #64748b;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .summary-table {{
            background: white;
            border-radius: 8px;
            overflow: hidden;
            box-shadow: 0 1px 3px rgba(0,0,0,0.08);
        }}
        .summary-table table {{ width: 100%; border-collapse: collapse; }}
        .summary-table th, .summary-table td {{
            padding: 10px 16px;
            text-align: left;
            border-bottom: 1px solid #f1f5f9;
        }}
        .summary-table th {{
            background: #f8fafc;
            font-size: 12px;
            text-transform: uppercase;
            color: #64748b;
            letter-spacing: 0.05em;
        }}
        .sev-label {{ font-weight: 600; }}
        .sev-critical-row {{ background: #fff1f2; }}
        .sev-high-row {{ background: #fff7ed; }}
        .sev-medium-row {{ background: #fffbeb; }}
        .sev-low-row {{ background: #f0fdf4; }}

        /* Severity badges */
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.04em;
            text-transform: uppercase;
        }}
        .sev-critical {{ background: #dc2626; color: white; }}
        .sev-high {{ background: #ea580c; color: white; }}
        .sev-medium {{ background: #d97706; color: white; }}
        .sev-low {{ background: #059669; color: white; }}
        .sev-info {{ background: #6b7280; color: white; }}
        .conf-badge {{ background: #e0e7ff; color: #4338ca; }}
        .new-badge {{ background: #fce7f3; color: #be185d; }}
        .known-badge {{ background: #f1f5f9; color: #475569; }}

        /* Finding cards */
        .finding-card {{
            background: white;
            border-radius: 8px;
            margin-bottom: 16px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.08);
            border-left: 4px solid #e2e8f0;
            overflow: hidden;
        }}
        .sev-critical-border {{ border-left-color: #dc2626; }}
        .sev-high-border {{ border-left-color: #ea580c; }}
        .sev-medium-border {{ border-left-color: #d97706; }}
        .sev-low-border {{ border-left-color: #059669; }}
        .sev-info-border {{ border-left-color: #6b7280; }}
        .finding-header {{ padding: 16px 20px; border-bottom: 1px solid #f1f5f9; }}
        .finding-title-row {{
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
            margin-bottom: 8px;
        }}
        .finding-check-id {{
            font-size: 12px;
            font-family: monospace;
            color: #64748b;
            background: #f1f5f9;
            padding: 2px 6px;
            border-radius: 3px;
        }}
        .finding-title {{ font-size: 15px; font-weight: 600; color: #0f172a; }}
        .finding-meta {{
            font-size: 12px;
            color: #64748b;
            display: flex;
            gap: 16px;
            flex-wrap: wrap;
        }}
        .finding-body {{ padding: 16px 20px; }}
        .finding-section {{ margin-bottom: 16px; }}
        .finding-section h4 {{
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #64748b;
            margin-bottom: 6px;
        }}
        .finding-section p {{ font-size: 14px; color: #334155; }}
        .finding-details-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }}
        @media (max-width: 600px) {{ .finding-details-grid {{ grid-template-columns: 1fr; }} }}

        /* Evidence */
        .evidence-summary {{ color: #475569; font-style: italic; margin-bottom: 8px; }}
        .evidence-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
            margin-top: 8px;
        }}
        .evidence-table th, .evidence-table td {{
            padding: 6px 10px;
            border: 1px solid #e2e8f0;
            text-align: left;
        }}
        .evidence-table th {{
            background: #f8fafc;
            font-weight: 600;
            width: 130px;
            color: #475569;
        }}

        /* Remediation */
        .remediation-block {{
            background: #f0fdf4;
            border: 1px solid #bbf7d0;
            border-radius: 6px;
            padding: 12px 16px;
            font-size: 13px;
            color: #14532d;
            font-family: "SFMono-Regular", Consolas, monospace;
        }}

        /* FP note */
        .fp-note {{
            background: #fffbeb;
            border: 1px solid #fcd34d;
            border-radius: 6px;
            padding: 10px 14px;
            font-size: 13px;
            color: #78350f;
            margin-top: 12px;
        }}

        /* No findings */
        .no-findings {{
            background: white;
            border-radius: 8px;
            padding: 40px;
            text-align: center;
            color: #16a34a;
            font-size: 18px;
            font-weight: 600;
            box-shadow: 0 1px 3px rgba(0,0,0,0.08);
        }}

        .scan-failed {{ color: #b91c1c; }}

        /* Additional URLs */
        summary {{ cursor: pointer; font-size: 13px; color: #475569; }}
        .url-list {{ padding: 8px 0 0 20px; }}
        .url-list li {{ margin-bottom: 4px; }}

        /* Errors and limitations */
        .error-list, .limitations-list {{
            background: white;
            border-radius: 8px;
            padding: 20px 20px 20px 40px;
            box-shadow: 0 1px 3px rgba(0,0,0,0.08);
        }}
        .error-list li {{ color: #dc2626; margin-bottom: 4px; }}
        .limitations-list li {{ color: #475569; margin-bottom: 4px; }}

        /* Disclaimer */
        .disclaimer {{
            background: #fef3c7;
            border: 1px solid #fcd34d;
            border-radius: 8px;
            padding: 16px 20px;
            margin-bottom: 32px;
            font-size: 13px;
            color: #92400e;
        }}
        .disclaimer strong {{ display: block; margin-bottom: 4px; }}

        /* Footer */
        .report-footer {{
            background: #0f172a;
            color: rgba(255,255,255,0.5);
            text-align: center;
            padding: 20px;
            font-size: 12px;
            margin-top: 40px;
        }}
    </style>
</head>
<body>

<header class="report-header">
    <div class="header-brand">Zelythion Security Scanner v{_e(__version__)}</div>
    <div class="header-title">Security Scan Report</div>
    <div class="header-target">{safe_target}</div>
    <div class="header-meta">
        <div class="header-meta-item">
            <span class="label">Profile</span>
            <span class="value">{_e(result.scan_profile.title())}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">Login</span>
            <span class="value">{"Yes" if result.authenticated else "No"}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">JavaScript</span>
            <span class="value">{"Yes" if result.rendered else "No"}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">Started</span>
            <span class="value">{_fmt_dt(result.started_at)}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">Duration</span>
            <span class="value">{_fmt_duration(result.stats.duration_seconds)}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">Status</span>
            <span class="value">{_STATUS_LABEL[result.status]}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">Requests</span>
            <span class="value">{result.stats.total_requests}</span>
        </div>
        <div class="header-meta-item">
            <span class="label">Pages</span>
            <span class="value">{result.stats.pages_discovered}</span>
        </div>
    </div>
</header>

<main class="report-container">
    <div class="disclaimer">
        <strong>⚠ Authorization &amp; Limitation Notice</strong>
        This report was produced by Zelythion for authorized security testing only.
        A scan with no findings does not guarantee the target is secure — coverage
        is limited to passive observable checks. Active testing is not performed.
        Content created by JavaScript, and pages that require a login, are only
        covered if the scan was set up for them.
    </div>

    <section class="report-section" id="summary">
        <h2>Summary</h2>
        <div class="summary-grid">
            <div class="summary-card">
                <div class="count" style="color:#0f172a">{total}</div>
                <div class="label">Total Findings</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#dc2626">{counts["critical"]}</div>
                <div class="label">Critical</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#ea580c">{counts["high"]}</div>
                <div class="label">High</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#d97706">{counts["medium"]}</div>
                <div class="label">Medium</div>
            </div>
            <div class="summary-card">
                <div class="count" style="color:#059669">{counts["low"]}</div>
                <div class="label">Low</div>
            </div>
        </div>
        <div class="summary-table">
            <table>
                <thead><tr><th>Severity</th><th>Count</th></tr></thead>
                <tbody>{summary_rows}</tbody>
            </table>
        </div>
    </section>

    {baseline_html}

    <section class="report-section" id="findings">
        <h2>Findings ({total})</h2>
        {findings_html}
    </section>

    {errors_html}
    {limitations_html}
</main>

<footer class="report-footer">
    Generated by Zelythion v{_e(__version__)} &mdash;
    Report schema v{_e(REPORT_SCHEMA_VERSION)} &mdash;
    For authorized security testing only. Do not publish without redacting sensitive information.
</footer>

</body>
</html>"""
