"""
Zelythion reporting package.

Provides JSON and HTML report generation from scan results.
"""

from zelythion.reporting.html_report import generate_html_report, generate_html_report_to_file
from zelythion.reporting.json_report import generate_json_report, generate_json_report_to_file

__all__ = [
    "generate_json_report",
    "generate_json_report_to_file",
    "generate_html_report",
    "generate_html_report_to_file",
]
