"""Data models for parsed HAR transactions, token lineage, and endpoint contracts."""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class CaptureStatus(str, Enum):
    """Verification state of an endpoint's live request/response contract."""

    VERIFIED = "verified"
    PENDING_CAPTURE = "pending_capture"


class ActionSafety(str, Enum):
    """Distinguishes unauthenticated reads, gated reads, and irreversible state mutations."""

    PUBLIC_READ = "public_read"
    AUTHENTICATED_READ = "authenticated_read"
    IRREVERSIBLE_MUTATION = "irreversible_mutation"


class TokenSourceType(str, Enum):
    """Where a dynamic token or session value originated in an earlier HTTP response."""

    SET_COOKIE = "set_cookie"
    HTML_INPUT = "html_input"
    HTML_META = "html_meta"
    JSON_FIELD = "json_field"
    RESPONSE_HEADER = "response_header"


class TokenTargetType(str, Enum):
    """Where a dynamic token is sent in a subsequent HTTP request."""

    COOKIE_HEADER = "cookie_header"
    REQUEST_HEADER = "request_header"
    FORM_FIELD = "form_field"
    JSON_FIELD = "json_field"
    QUERY_PARAM = "query_param"


class MultipartPart(BaseModel):
    """Single part inside a multipart/form-data request."""

    name: str
    filename: str | None = None
    content_type: str | None = None
    is_file: bool = False
    preview: str = ""


class HarTransaction(BaseModel):
    """Normalized representation of one HAR 1.2 request/response entry."""

    index: int
    started_at: str = ""
    method: str
    url: str
    path: str
    query_params: dict[str, str] = Field(default_factory=dict)
    request_headers: dict[str, str] = Field(default_factory=dict)
    request_cookies: dict[str, str] = Field(default_factory=dict)
    request_mime_type: str | None = None
    request_text: str | None = None
    form_params: dict[str, str] = Field(default_factory=dict)
    multipart_parts: list[MultipartPart] = Field(default_factory=list)
    response_status: int = 0
    response_headers: dict[str, str] = Field(default_factory=dict)
    response_cookies: dict[str, str] = Field(default_factory=dict)
    response_mime_type: str | None = None
    response_text: str | None = None
    response_encoding: str | None = None
    resource_type: str | None = None
    time_ms: float = 0.0


class TokenBinding(BaseModel):
    """Directed edge proving a token produced by step `source_step` is consumed in `target_step`."""

    token_name: str
    source_step: int
    source_type: TokenSourceType
    source_locator: str
    target_step: int
    target_type: TokenTargetType
    target_locator: str
    sample_redacted: str = Field(
        description="Redacted preview of matched value (never full secret)."
    )


class EndpointSpec(BaseModel):
    """Contract summary for an endpoint observed or declared in a portal flow."""

    step_index: int | None = None
    operation_id: str
    method: str
    path: str
    capture_status: CaptureStatus
    action_safety: ActionSafety
    requires_cookies: list[str] = Field(default_factory=list)
    requires_headers: dict[str, str] = Field(default_factory=dict)
    dynamic_bindings: list[TokenBinding] = Field(default_factory=list)
    uses_multipart: bool = False
    captcha_detected: bool = False
    otp_detected: bool = False
    response_schema_keys: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class FlowAnalysis(BaseModel):
    """Complete reverse-engineering analysis of a HAR capture."""

    base_url: str
    total_raw_entries: int
    filtered_transactions: list[HarTransaction]
    endpoints: list[EndpointSpec]
    bindings: list[TokenBinding]
    anti_bot_signals: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
