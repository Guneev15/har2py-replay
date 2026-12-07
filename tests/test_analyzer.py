"""Tests for HAR 1.2 parsing, static noise filtering, and token lineage analysis."""

from har2py_replay.analyzer import FlowAnalyzer
from har2py_replay.models import ActionSafety, CaptureStatus, TokenSourceType, TokenTargetType
from har2py_replay.parser import parse_har_payload
from tests.har_recorder import record_portal_har


def test_filters_static_assets_but_retains_captcha_and_api_calls() -> None:
    har = record_portal_har()
    transactions, total_raw = parse_har_payload(har)

    assert total_raw == 9
    assert len(transactions) == 8
    paths = [t.path for t in transactions]
    assert "/static/app.css" not in paths
    assert "/captcha" in paths


def test_discovers_cookie_csrf_otp_bearer_and_draft_bindings() -> None:
    har = record_portal_har()
    transactions, total_raw = parse_har_payload(har)
    analysis = FlowAnalyzer().analyze(transactions, total_raw_entries=total_raw)

    assert analysis.base_url == "https://portal.test"
    binding_pairs = {(b.source_type, b.target_type, b.token_name) for b in analysis.bindings}

    assert (
        TokenSourceType.SET_COOKIE,
        TokenTargetType.COOKIE_HEADER,
        "portal_sid",
    ) in binding_pairs
    assert (TokenSourceType.HTML_INPUT, TokenTargetType.FORM_FIELD, "_csrf_token") in binding_pairs
    assert (
        TokenSourceType.JSON_FIELD,
        TokenTargetType.JSON_FIELD,
        "otp_challenge_id",
    ) in binding_pairs
    assert (
        TokenSourceType.JSON_FIELD,
        TokenTargetType.REQUEST_HEADER,
        "bearer_token",
    ) in binding_pairs
    assert (TokenSourceType.JSON_FIELD, TokenTargetType.JSON_FIELD, "draft_id") in binding_pairs


def test_distinguishes_public_auth_and_irreversible_and_pending_capture() -> None:
    har = record_portal_har()
    transactions, total_raw = parse_har_payload(har)
    analysis = FlowAnalyzer().analyze(
        transactions,
        total_raw_entries=total_raw,
        extra_pending_endpoints=[
            {
                "operation_id": "get_hearing_orders_unverified",
                "method": "GET",
                "path": "/api/cases/orders",
                "action_safety": "authenticated_read",
            }
        ],
    )

    by_path = {ep.path: ep for ep in analysis.endpoints}
    assert by_path["/public/cause-list"].action_safety == ActionSafety.PUBLIC_READ
    assert by_path["/api/cases/search"].action_safety == ActionSafety.AUTHENTICATED_READ
    assert by_path["/api/efiling/upload"].action_safety == ActionSafety.IRREVERSIBLE_MUTATION
    assert by_path["/api/efiling/upload"].uses_multipart is True
    assert by_path["/api/efiling/submit-appeal"].action_safety == ActionSafety.IRREVERSIBLE_MUTATION
    assert by_path["/captcha"].captcha_detected is True
    assert by_path["/auth/verify-otp"].otp_detected is True
    assert by_path["/api/cases/orders"].capture_status == CaptureStatus.PENDING_CAPTURE
