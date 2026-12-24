"""
Zelythion configuration models.

All configuration is validated through Pydantic to ensure type safety and
to catch misconfiguration early, before any network activity occurs.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator

from zelythion.auth import validate_auth_header


class ScanProfile(StrEnum):
    """Scan aggressiveness profile."""

    passive = "passive"
    """
    Conservative passive scanning only.
    No active test payloads are sent. HTTP requests are limited to
    reconnaissance and observation.
    """

    active = "active"
    """
    Active testing enabled.
    Narrow, non-destructive test payloads may be sent.
    Requires explicit operator confirmation.
    """


class OutputFormat(StrEnum):
    """Report output format."""

    text = "text"
    json = "json"
    html = "html"
    sarif = "sarif"


class ScanConfig(BaseModel):
    """
    Validated configuration for a single scan run.

    All resource limits are bounded to prevent runaway scans.
    """

    # Validation errors must not repeat the input, which can contain credentials.
    model_config = {"frozen": True, "hide_input_in_errors": True}

    # --- Target ---
    target: str = Field(description="Normalized target URL (https://hostname[:port][/path]).")
    exclude: tuple[str, ...] = Field(
        default=(),
        description="Paths that must not be requested, such as /admin or /reports/*.",
    )

    # --- Login ---
    auth_headers: dict[str, SecretStr] = Field(
        default_factory=dict,
        description="Headers of a logged-in session, such as Cookie or Authorization.",
    )

    # --- Profile ---
    profile: ScanProfile = Field(
        default=ScanProfile.passive,
        description="Scan aggressiveness profile.",
    )

    # --- Output ---
    output_format: OutputFormat = Field(
        default=OutputFormat.text,
        description="Report output format.",
    )
    output_file: str | None = Field(
        default=None,
        description="Optional file path to write the report to.",
    )

    # --- Crawl limits ---
    max_depth: int = Field(
        default=2,
        ge=0,
        le=10,
        description="Maximum link-following depth from the start URL.",
    )
    max_pages: int = Field(
        default=50,
        ge=1,
        le=500,
        description="Maximum number of distinct pages to visit.",
    )
    max_requests: int = Field(
        default=200,
        ge=1,
        le=2000,
        description="Hard ceiling on total HTTP requests per scan.",
    )

    # --- Timeouts and concurrency ---
    timeout: float = Field(
        default=10.0,
        ge=1.0,
        le=120.0,
        description="Per-request timeout in seconds.",
    )
    connect_timeout: float = Field(
        default_factory=lambda data: min(5.0, data.get("timeout", 5.0)),
        ge=1.0,
        le=30.0,
        description="TCP connection timeout in seconds (default 5, or timeout if lower).",
    )
    max_concurrency: int = Field(
        default=5,
        ge=1,
        le=20,
        description="Maximum simultaneous HTTP connections.",
    )
    max_scan_duration: float = Field(
        default=300.0,
        ge=10.0,
        le=3600.0,
        description="Hard ceiling on total scan duration in seconds.",
    )

    # --- Response limits ---
    max_response_size: int = Field(
        default=5 * 1024 * 1024,  # 5 MB
        ge=1024,
        le=50 * 1024 * 1024,
        description="Maximum response body to read per request, in bytes.",
    )
    max_redirects: int = Field(
        default=5,
        ge=0,
        le=20,
        description="Maximum redirects to follow per request.",
    )

    # --- Request rate ---
    requests_per_second: float = Field(
        default=5.0,
        ge=0.1,
        le=50.0,
        description="Target request rate limit (requests per second).",
    )

    # --- Behaviour flags ---
    render: bool = Field(
        default=False,
        description="Run the scripts of each page in a headless browser to find more content.",
    )
    lab_mode: bool = Field(
        default=False,
        description=(
            "Permit loopback and private network targets, for scanning local test "
            "environments. Cloud metadata endpoints stay blocked."
        ),
    )
    verify_tls: bool = Field(
        default=True,
        description=(
            "Verify TLS certificates. Can only be disabled in lab mode, for local "
            "environments with self-signed certificates."
        ),
    )
    follow_redirects: bool = Field(
        default=True,
        description="Follow HTTP redirects (scope-validated at each step).",
    )
    verbose: bool = Field(
        default=False,
        description="Enable verbose diagnostic output.",
    )

    # --- Validators ---

    @field_validator("target")
    @classmethod
    def target_must_be_http(cls, v: str) -> str:
        stripped = v.strip()
        if not (stripped.startswith("http://") or stripped.startswith("https://")):
            raise ValueError(f"Target must be an http:// or https:// URL, got: {stripped!r}")
        return stripped

    @field_validator("exclude")
    @classmethod
    def exclusions_must_match_paths(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for pattern in v:
            if not pattern.startswith(("/", "*")):
                raise ValueError(f"An excluded path must start with / or *, got: {pattern!r}")
        return v

    @field_validator("auth_headers")
    @classmethod
    def auth_headers_must_be_sendable(cls, v: dict[str, SecretStr]) -> dict[str, SecretStr]:
        for name, value in v.items():
            validate_auth_header(name, value.get_secret_value())
        return v

    @model_validator(mode="after")
    def unverified_tls_requires_lab_mode(self) -> ScanConfig:
        if not self.verify_tls and not self.lab_mode:
            raise ValueError("verify_tls can only be disabled together with lab_mode.")
        return self

    @model_validator(mode="after")
    def connect_timeout_le_request_timeout(self) -> ScanConfig:
        if self.connect_timeout > self.timeout:
            raise ValueError(
                f"connect_timeout ({self.connect_timeout}s) must be ≤ timeout ({self.timeout}s)."
            )
        return self
