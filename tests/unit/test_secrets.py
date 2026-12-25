"""Tests for the check for exposed secrets. All values are random."""

from __future__ import annotations

import random
import string

import pytest

from zelythion.checks.secrets import ExposedSecretCheck
from zelythion.http_client import HttpResponse
from zelythion.models import Finding
from zelythion.utils import redact_text

ALPHANUMERIC = string.ascii_letters + string.digits


def _random(length: int, characters: str = ALPHANUMERIC) -> str:
    return "".join(random.Random(length).choices(characters, k=length))


def _check(body: str, content_type: str = "text/html", status: int = 200) -> list[Finding]:
    headers = {"content-type": content_type}
    return ExposedSecretCheck().run(
        HttpResponse("https://example.com/", status, headers, body.encode())
    )


BEGIN, END = ("-----" + word + " RSA PRIVATE KEY-----" for word in ("BEGIN", "END"))

SECRETS = [
    ("private key", BEGIN + "\n", _random(64) + "\n" + _random(60) + "\n" + END),
    ("private key", BEGIN + "\\n", _random(64) + "\\n" + _random(60) + "\\n" + END),
    ("private key", BEGIN + "\\n", _random(50) + "\\/" + _random(300) + "\\n" + END),
    ("private key", BEGIN + "<br>", _random(64) + "<br>" + _random(60) + "<br>" + END),
    ("private key", BEGIN + '\\n" +\n"', _random(64) + '\\n" +\n"' + _random(60) + END),
    ("AWS secret access key", "<SecretAccessKey>", _random(40)),
    ("AWS secret access key", '\\"secretAccessKey\\":\\"', _random(19) + "\\/" + _random(20)),
    ("AWS secret access key", "&quot;secretAccessKey&quot;:&quot;", _random(40)),
    (
        "GitHub token",
        "KEY_ghs_",
        "1234567_eyJ" + _random(33) + ".eyJ" + _random(90) + "." + _random(99),
    ),
    ("GitHub token", "\\u0022ghp_", _random(36)),
    ("GitHub token", "/a%3Dghp_", _random(36)),
    ("GitLab token", "glrt-", _random(200) + ".01.0w" + _random(7, string.digits)),
    ("Slack token", "xoxe.xoxb-1-", _random(160)),
    ("Slack token", "xapp-1-", "A" + _random(10) + "-1234567890123-" + _random(64)),
    (
        "Slack webhook",
        "hooks.slack.com\\/services\\/",
        f"T{_random(9)}\\/B{_random(9)}\\/{_random(24)}",
    ),
    ("OpenAI API key", "sk-", _random(20) + "T3BlbkFJ" + _random(20)[::-1]),
    ("AWS secret access key", "aws_secret_access_key = ", _random(40)),
    ("AWS secret access key", '"secretAccessKey":"', _random(40)),
    ("GitHub token", "ghp_", _random(36)),
    ("GitHub token", "github_pat_", _random(22) + "_" + _random(59)),
    ("GitLab token", "glpat-", _random(20)),
    ("Slack token", "xoxb-", "123456789012-" + _random(24)),
    (
        "Slack webhook",
        "https://hooks.slack.com/services/",
        f"T{_random(9)}/B{_random(9)}/{_random(24)}",
    ),
    ("Stripe secret key", "sk_live_", _random(24)),
    ("Stripe secret key", "rk_live_", _random(99)),
    ("SendGrid API key", "SG.", _random(22) + "." + _random(43)),
    ("npm token", "npm_", _random(36)),
    ("Shopify token", "shpat_", _random(32, "0123456789abcdef")),
    ("OpenAI API key", "sk-proj-", _random(48)),
]


@pytest.mark.parametrize(("kind", "prefix", "value"), SECRETS)
def test_found_but_not_repeated(kind: str, prefix: str, value: str) -> None:
    (finding,) = _check(f"<script>var a = '{prefix}{value}';</script>")
    assert finding.title == f"{kind} exposed"
    assert value[:20] not in finding.model_dump_json()
    assert value[-20:] not in finding.model_dump_json()


@pytest.mark.parametrize(
    "secret",
    [
        *(f"gh{letter}_{_random(36)}" for letter in "opsur"),
        *(
            f"gl{name}-{_random(20)}"
            for name in "pat dt rt ptt cbt oas ft agent soat imt ffct".split()
        ),
        *(f"xox{letter}-123456789012-{_random(24)}" for letter in "abeprs"),
        *(f"{letter}k_live_{_random(24)}" for letter in "rs"),
        *(f"shp{name}_{_random(32, '0123456789abcdefABCDEF')}" for name in "at ca pa ss".split()),
        *(f"sk-{name}-{_random(48)}" for name in ("proj", "svcacct", "admin")),
        *(f"{name}={_random(40)}" for name in ("SECRET_ACCESS_KEY", "SecretAccessKey")),
    ],
)
def test_every_variant_of_a_format_is_found(secret: str) -> None:
    assert len(_check(secret, "application/x-javascript")) == 1


@pytest.mark.parametrize(("kind", "prefix", "value"), SECRETS)
def test_removed_from_all_evidence(kind: str, prefix: str, value: str) -> None:
    text = redact_text(f"before '{prefix}{value}' after")
    assert value[:20] not in text
    assert value[-20:] not in text
    assert text.startswith("before ")
    assert text.endswith(" after")


@pytest.mark.parametrize(
    "body",
    [
        "pk_live_" + _random(24),
        "sk_test_" + _random(24),
        "sk_live_" + "x" * 24,
        "task_live_" + _random(24),
        "ghp_" + _random(20),
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY",
        "-----BEGIN PUBLIC KEY-----\n" + _random(64),
        "-----BEGIN PRIVATE " + "KEY-----\n...\n-----END PRIVATE KEY-----",
        "hooks.slack.com/services/T00000000/B00000000/" + "X" * 24,
        "xoxb-123456789012-1234567890123-" + "x" * 24,
        "sk_live_" + "1234567890" * 3,
        "/assets/sk-proj-ects-and-other-things.css",
    ],
)
def test_nothing_to_report(body: str) -> None:
    assert _check(body) == []


def test_text_responses_with_any_status() -> None:
    body = "npm_" + _random(36)
    for content_type in ("application/json", "application/ld+json", "text/plain; a=b", ""):
        assert _check(body, content_type)
    assert _check(body, status=500)
    assert not _check(body, "image/png")


def test_same_secret_with_and_without_escapes() -> None:
    first, second = _random(19), _random(20)
    plain = _check(f"secretAccessKey={first}/{second}")
    escaped = _check(f'"secretAccessKey":"{first}\\/{second}"')
    assert plain[0].affected_component == escaped[0].affected_component


def test_each_secret_once() -> None:
    first, second = "npm_" + _random(36), "npm_" + _random(36)[::-1]
    findings = _check(f"{first} {second} {first}")
    assert len({finding.affected_component for finding in findings}) == len(findings) == 2


def test_hostile_pages_are_limited() -> None:
    values = (f"npm_{_random(30)}{number:06}" for number in range(100))
    assert len(_check(" ".join(values))) == 20
