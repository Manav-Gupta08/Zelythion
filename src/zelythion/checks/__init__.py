"""
Zelythion security checks package.

All checks implement the BaseCheck interface and return list[Finding].
"""

from zelythion.checks.base import BaseCheck
from zelythion.checks.cookies import ALL_COOKIE_CHECKS
from zelythion.checks.disclosure import ALL_DISCLOSURE_CHECKS
from zelythion.checks.headers import ALL_HEADER_CHECKS
from zelythion.checks.tls import ALL_TLS_CHECKS

__all__ = [
    "BaseCheck",
    "ALL_HEADER_CHECKS",
    "ALL_COOKIE_CHECKS",
    "ALL_TLS_CHECKS",
    "ALL_DISCLOSURE_CHECKS",
]
