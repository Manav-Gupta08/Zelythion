"""
Zelythion security checks package.

All checks implement the BaseCheck interface and return list[Finding].
ALL_CHECKS is the registry that both the orchestrator and the CLI use; a new
check only needs to be added to its module's list.
"""

from zelythion.checks.base import BaseCheck
from zelythion.checks.caching import ALL_CACHING_CHECKS
from zelythion.checks.cookies import ALL_COOKIE_CHECKS
from zelythion.checks.cors import ALL_CORS_CHECKS
from zelythion.checks.csp import ALL_CSP_CHECKS
from zelythion.checks.disclosure import ALL_DISCLOSURE_CHECKS
from zelythion.checks.forms import ALL_FORM_CHECKS
from zelythion.checks.headers import ALL_HEADER_CHECKS
from zelythion.checks.integrity import ALL_INTEGRITY_CHECKS
from zelythion.checks.libraries import ALL_LIBRARY_CHECKS
from zelythion.checks.secrets import ALL_SECRET_CHECKS
from zelythion.checks.tls import ALL_TLS_CHECKS

ALL_CHECKS: tuple[BaseCheck, ...] = (
    *ALL_HEADER_CHECKS,
    *ALL_CSP_CHECKS,
    *ALL_COOKIE_CHECKS,
    *ALL_TLS_CHECKS,
    *ALL_DISCLOSURE_CHECKS,
    *ALL_INTEGRITY_CHECKS,
    *ALL_FORM_CHECKS,
    *ALL_LIBRARY_CHECKS,
    *ALL_CORS_CHECKS,
    *ALL_SECRET_CHECKS,
    *ALL_CACHING_CHECKS,
)

__all__ = [
    "ALL_CACHING_CHECKS",
    "ALL_CHECKS",
    "ALL_COOKIE_CHECKS",
    "ALL_CORS_CHECKS",
    "ALL_CSP_CHECKS",
    "ALL_DISCLOSURE_CHECKS",
    "ALL_FORM_CHECKS",
    "ALL_HEADER_CHECKS",
    "ALL_INTEGRITY_CHECKS",
    "ALL_LIBRARY_CHECKS",
    "ALL_SECRET_CHECKS",
    "ALL_TLS_CHECKS",
    "BaseCheck",
]
