"""
JavaScript library checks.

Checks implemented:
  LIB-001  JavaScript library with known vulnerabilities

Coverage notes:
- The check is passive. It reads the version from the addresses of scripts and requests
  nothing. Libraries that are bundled, or served without their version, are missed.
- Scripts with only a part of a library are not reported, such as handlebars.runtime.js,
  because many of the vulnerabilities are not in them.
- _ADVISORIES has vulnerabilities that matter in browsers, of libraries whose version
  is often in the address. It is as of December 2026 and not complete.
- At most 20 versions are reported per page.
- Parameters such as "?ver=3.4.1" are not evaluated, since many sites put their own version
  there. The jQuery that is part of WordPress is the exception.

False-positive conditions:
- Most of these vulnerabilities only matter if the site passes untrusted data to the
  affected function.
- Some vendors fix old versions without changing the version.

References:
  https://osv.dev/
  https://cwe.mitre.org/data/definitions/1395.html
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

from zelythion.checks.base import OWASP_A03, BaseCheck, is_html_page
from zelythion.http_client import HttpResponse
from zelythion.models import Confidence, DetectionMethod, Finding, Severity

# Longer addresses are not those of a library. The limit bounds the time for each.
_MAX_URL_CHARS = 2_000

# A page needs few libraries. The limit keeps reports of hostile pages readable.
_MAX_FINDINGS = 20

# Major, minor, patch, and 0 for a preview or 1 for a release.
_Version = tuple[int, int, int, int]


@dataclass(frozen=True)
class _Library:
    name: str
    packages: str
    """Pattern of its names in the npm registry."""
    directories: str
    """Pattern of the directories that CDNs have for it."""
    file: str
    """Pattern of the file name, without version and extension."""
    advisories: tuple[tuple[str, str, str], ...]
    """CVE, first affected version, and first version that is not affected."""
    own_cdn: str | None = None
    """Pattern of what comes before the version on a CDN that is only for this library."""
    versioned_file: str | None = None
    """Like file, for names with a version, if file alone is too common a word."""


_ADVISORIES = (
    _Library(
        "jQuery",
        r"jquery",
        r"jquery",
        r"jquery",
        (
            ("CVE-2020-11023", "1.0.3", "3.5.0"),
            ("CVE-2020-11022", "1.12.0", "3.5.0"),
            ("CVE-2019-11358", "1.1.4", "3.4.0"),
            ("CVE-2015-9251", "0.0.0", "1.12.2"),
            ("CVE-2015-9251", "1.12.3", "3.0.0"),
            ("CVE-2020-7656", "1.2.1", "1.9.0"),
            ("CVE-2012-6708", "0.0.0", "1.9.0"),
            ("CVE-2011-4969", "0.0.0", "1.6.3"),
        ),
    ),
    _Library(
        "jQuery UI",
        r"jquery-ui(?:-dist)?",
        r"jquery[.-]?ui|ui",
        r"jquery-ui",
        (
            ("CVE-2022-31160", "0.0.0", "1.13.2"),
            ("CVE-2021-41184", "0.0.0", "1.13.0"),
            ("CVE-2021-41183", "0.0.0", "1.13.0"),
            ("CVE-2021-41182", "0.0.0", "1.13.0"),
            ("CVE-2016-7103", "0.0.0", "1.12.0"),
            ("CVE-2012-6662", "0.0.0", "1.10.0"),
            ("CVE-2010-5312", "1.7.0", "1.10.0"),
        ),
    ),
    _Library(
        "Bootstrap",
        r"bootstrap",
        r"(?:twitter-)?bootstrap",
        r"bootstrap",
        (
            ("CVE-2024-6485", "1.4.0", "3.4.2"),
            ("CVE-2019-8331", "3.0.0", "3.4.1"),
            ("CVE-2019-8331", "4.0.0", "4.3.1"),
            ("CVE-2018-20677", "0.0.0", "3.4.0"),
            ("CVE-2018-20676", "0.0.0", "3.4.0"),
            ("CVE-2018-14042", "2.3.0", "3.4.0"),
            ("CVE-2018-14042", "4.0.0", "4.1.2"),
            ("CVE-2018-14041", "4.0.0", "4.1.2"),
            ("CVE-2018-14040", "2.3.0", "3.4.0"),
            ("CVE-2018-14040", "4.0.0", "4.1.2"),
            ("CVE-2016-10735", "2.0.4", "3.4.0"),
        ),
    ),
    _Library(
        "AngularJS",
        r"angular",
        r"angular(?:js|\.js)?",
        r"angular",
        (
            ("CVE-2026-11998", "1.2.0", "1.8.4"),
            ("CVE-2022-25869", "0.0.0", "1.8.4"),
            ("CVE-2020-7676", "0.0.0", "1.8.0"),
            ("CVE-2019-10768", "0.0.0", "1.7.9"),
            ("CVE-2019-14863", "0.0.0", "1.5.0"),
        ),
        own_cdn=r"code\.angularjs\.org",
    ),
    _Library(
        "Lodash",
        r"lodash",
        r"lodash(?:\.js)?",
        r"lodash",
        (
            ("CVE-2026-2950", "4.17.23", "4.18.1"),
            ("CVE-2026-4800", "4.0.0", "4.18.0"),
            ("CVE-2025-13465", "4.0.0", "4.17.23"),
            ("CVE-2021-23337", "0.0.0", "4.17.21"),
            ("CVE-2020-8203", "3.7.0", "4.17.19"),
            ("CVE-2019-10744", "0.0.0", "4.17.12"),
            ("CVE-2018-16487", "0.0.0", "4.17.11"),
            ("CVE-2018-3721", "0.0.0", "4.17.5"),
        ),
    ),
    _Library(
        "Handlebars",
        r"handlebars",
        r"handlebars(?:\.js)?",
        r"handlebars",
        (
            ("CVE-2026-106446", "4.0.0", "4.7.10"),
            ("CVE-2026-106445", "3.0.0", "4.7.10"),
            ("CVE-2026-33937", "3.0.0", "4.7.9"),
            ("CVE-2021-23383", "0.0.0", "4.7.7"),
            ("CVE-2021-23369", "0.0.0", "4.7.7"),
            ("CVE-2019-19919", "0.0.0", "3.0.8"),
            ("CVE-2019-19919", "4.0.0", "4.3.0"),
            ("CVE-2015-8861", "0.0.0", "4.0.0"),
        ),
    ),
    _Library(
        "Underscore",
        r"underscore",
        r"underscore(?:\.js)?",
        r"underscore(?:-umd|-esm)?",
        (("CVE-2021-23358", "1.3.2", "1.12.1"),),
    ),
    _Library(
        "Knockout",
        r"knockout",
        r"knockout",
        r"knockout",
        (("CVE-2019-14862", "0.0.0", "3.5.0"),),
    ),
    _Library(
        "Mustache",
        r"mustache",
        r"mustache(?:\.js)?",
        r"mustache",
        (("CVE-2015-8862", "0.0.0", "2.2.1"),),
    ),
    _Library(
        "Prism",
        r"prismjs",
        r"prism(?:js)?",
        r"prism",
        (
            ("CVE-2024-53382", "0.0.0", "1.30.0"),
            ("CVE-2022-23647", "1.14.0", "1.27.0"),
            ("CVE-2020-15138", "1.1.0", "1.21.0"),
        ),
    ),
    _Library(
        "Select2",
        r"select2",
        r"select2",
        r"select2",
        (("CVE-2016-10744", "0.0.0", "4.0.6"),),
    ),
    _Library(
        "DataTables",
        r"datatables(?:\.net)?",
        r"(?:jquery\.)?datatables(?:\.net)?",
        r"(?:jquery\.)?datatables",
        (
            ("CVE-2021-23445", "0.0.0", "1.11.3"),
            ("CVE-2020-28458", "0.0.0", "1.10.22"),
        ),
        own_cdn=r"cdn\.datatables\.net(?:/v/[\w./-]{1,200}/dt-)?",
    ),
    _Library(
        "Video.js",
        r"video\.js",
        r"video(?:\.js|js)",
        r"video",
        (("CVE-2021-23414", "0.0.0", "7.14.3"),),
        own_cdn=r"vjs\.zencdn\.net",
        versioned_file=r"video[.-]?js",
    ),
)

_VERSION = r"v?(\d{1,3}\.\d{1,3}\.\d{1,3})(-?(?:alpha|beta|rc|pre)[\w.-]{0,20})?"
# The version of old files can have two parts, such as jquery-1.4.js. In the address of a
# CDN, two parts stand for the latest version of that branch.
_FILE_VERSION = r"v?(\d{1,3}\.\d{1,3}(?:\.\d{1,3})?)(-?(?:alpha|beta|rc|pre)[\w.-]{0,20}?)?"
# Endings of the library's own files, and a hash. Others are plugins with their own version.
_END = (
    r"(?:[.-](?:min|slim|pack|bundle|full|compat|custom|debug|amd|umd|esm)){0,3}"
    r"(?:[.-][0-9a-f]{8,64})?\.js"
)


def _patterns(library: _Library) -> tuple[re.Pattern[str], ...]:
    """Return patterns for the host and path of a script."""
    file = rf"(?:[^/,]{{1,50}}/){{0,4}}{library.file}{_END}"
    patterns = [
        # /js/jquery-3.4.1.min.js
        rf"/{library.versioned_file or library.file}[.-]{_FILE_VERSION}{_END}$",
        # unpkg.com/jquery@3.4.1, but not /@scope/jquery@3.4.1
        rf"(?:^[^/]*/|[/,]npm/)(?:{library.packages})@{_VERSION}(?:/(?:{file}|\+esm)?)?(?=,|$)",
        # /ajax/libs/jquery/3.4.1/jquery.min.js
        rf"/(?:{library.directories})/{_VERSION}/{file}$",
    ]
    if library.own_cdn:
        patterns.append(rf"^{library.own_cdn}/?{_VERSION}/{file}$")
    return tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)


_PATTERNS = tuple((library, _patterns(library)) for library in _ADVISORIES)
_WORDPRESS_JQUERY_RE = re.compile(r"/wp-includes/js/jquery/jquery(?:\.min)?\.js$")
_WORDPRESS_VERSION_RE = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3})(-wp)?")
_WORDPRESS_FIXES = frozenset({"CVE-2019-11358"})  # In the versions that end in -wp.


def _parse_version(version: str, suffix: str | None = None) -> _Version:
    major, minor, patch = (*map(int, version.split(".")), 0)[:3]
    return major, minor, patch, 0 if suffix and suffix != "-wp" else 1


def _is_affected(library: _Library, version: str) -> bool:
    parsed = _parse_version(version)
    return any(
        _parse_version(first) <= parsed < _parse_version(fixed)
        for _, first, fixed in library.advisories
    )


def _versions(url: str) -> list[tuple[_Library, str, str | None]]:
    """Return the libraries that an address names, with their version and its suffix."""
    parsed = urllib.parse.urlsplit(url)
    path = f"{parsed.hostname or ''}/{urllib.parse.unquote(parsed.path).removeprefix('/')}"
    found = []
    for library, patterns in _PATTERNS:
        for pattern in patterns:
            if match := pattern.search(path):
                found.append((library, match.group(1), match.group(2)))
                break
    if _WORDPRESS_JQUERY_RE.search(path):
        version = urllib.parse.parse_qs(parsed.query).get("ver", [""])[0]
        if match := _WORDPRESS_VERSION_RE.fullmatch(version):
            found.append((_ADVISORIES[0], match.group(1), match.group(2)))
    return found


class VulnerableLibraryCheck(BaseCheck):
    check_id = "LIB-001"
    name = "JavaScript library with known vulnerabilities"
    description = (
        "Checks whether pages load a version of a common JavaScript library that has published "
        "vulnerabilities. The version is read from the address of the script."
    )
    owasp = OWASP_A03
    detection_method = DetectionMethod.passive_body

    def run(self, response: HttpResponse) -> list[Finding]:
        if not is_html_page(response):
            return []
        findings: dict[tuple[str, str], Finding] = {}
        for resource in response.page.resources:
            if resource.kind != "script" or len(resource.url) > _MAX_URL_CHARS:
                continue
            try:
                # Browsers ignore line breaks and tabs in addresses.
                url = re.sub(r"[\r\n\t]", "", resource.url)
                versions = _versions(url)
            except ValueError:
                continue
            for library, number, suffix in versions:
                version = _parse_version(number, suffix)
                advisories = [
                    (cve, fixed)
                    for cve, first, fixed in library.advisories
                    if _parse_version(first) <= version < _parse_version(fixed)
                    and not (suffix == "-wp" and cve in _WORDPRESS_FIXES)
                ]
                key = (library.name, f"{number}{suffix or ''}")
                if advisories and key not in findings and len(findings) < _MAX_FINDINGS:
                    findings[key] = self._library_finding(
                        response, library, key[1], url, advisories
                    )
        return list(findings.values())

    def _library_finding(
        self,
        response: HttpResponse,
        library: _Library,
        version: str,
        url: str,
        advisories: list[tuple[str, str]],
    ) -> Finding:
        cves = list(dict.fromkeys(cve for cve, _ in advisories))
        name = library.name
        fixed = max((fixed for _, fixed in advisories), key=_parse_version)
        if _is_affected(library, fixed):  # By a problem that a later version introduced.
            fixed = max((fixed for _, _, fixed in library.advisories), key=_parse_version)
        if (name, fixed) in _WITHOUT_FIX:
            expected = "a supported library"
            advice = _WITHOUT_FIX[name, fixed]
        else:
            expected = f"{name} {fixed} or later"
            advice = f"Update {name} to version {fixed} or later."
        if "/wp-includes/" in url:
            advice = "This jQuery is a part of WordPress. Update WordPress."
        return self._finding(
            response,
            title=f"{name} {version} has known vulnerabilities",
            description=(
                f"The page loads {name} {version}, which is affected by {', '.join(cves)}. "
                "Whether an attacker can use them depends on how the site uses the library."
            ),
            severity=Severity.medium,
            confidence=Confidence.probable,
            component=f"JavaScript library: {name} {version}",
            cwe_ids=[1395],
            summary=f"The address of a script names the version: {url}",
            observed=f"{name} {version}",
            expected=expected,
            remediation=(
                f"{advice}\nRead the upgrade notes first, since a new major version can change "
                "how the library behaves. Remove the library if the site no longer needs it."
            ),
            references=[
                *(f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cves),
                "https://cwe.mitre.org/data/definitions/1395.html",
            ],
            false_positive_notes=(
                "Most of these vulnerabilities only matter if the site passes untrusted data to "
                "the affected function. Some vendors also fix old versions without changing "
                "the version."
            ),
        )


# Libraries whose last version of a branch is still affected.
_WITHOUT_FIX = {
    ("AngularJS", "1.8.4"): (
        "AngularJS is no longer maintained, and its last version is affected too. Move to a "
        "supported framework."
    ),
    ("Bootstrap", "3.4.2"): (
        "Bootstrap 3 is no longer maintained, and its last version is affected too. Update to "
        "a supported version of Bootstrap."
    ),
}


ALL_LIBRARY_CHECKS: list[BaseCheck] = [VulnerableLibraryCheck()]
