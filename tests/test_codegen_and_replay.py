"""End-to-end tests: generate Python replay client from HAR and execute it against a fresh portal."""

from __future__ import annotations

import importlib.util
import logging
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from har2py_replay.analyzer import FlowAnalyzer
from har2py_replay.codegen import ClientGenerator
from har2py_replay.parser import parse_har_payload
from har2py_replay.runtime import (
    IrreversibleActionError,
    PendingCaptureError,
    SecretRedactingFilter,
)
from tests.har_recorder import record_portal_har
from tests.target_portal import create_portal_app


class _TestClientRequestsAdapter:
    """Adapts FastAPI TestClient's `.request(...)` to look like `requests.Session`."""

    def __init__(self, test_client: TestClient) -> None:
        self._client = test_client
        self.headers: dict[str, str] = {}

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        merged_headers = {**self.headers, **(kwargs.pop("headers", {}) or {})}
        kwargs.pop("timeout", None)
        resp = self._client.request(method, url, headers=merged_headers, **kwargs)
        return resp


def _load_generated_module(client_file: Path) -> Any:
    spec = importlib.util.spec_from_file_location("generated_client", client_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_generated_client_replays_full_flow_with_fresh_tokens_and_enforces_guards(
    tmp_path: Path,
) -> None:
    # 1. Record HAR against portal instance #1
    har = record_portal_har()
    transactions, total_raw = parse_har_payload(har)
    analysis = FlowAnalyzer().analyze(
        transactions,
        total_raw_entries=total_raw,
        extra_pending_endpoints=[
            {
                "operation_id": "get_unverified_orders",
                "method": "GET",
                "path": "/api/cases/orders",
                "action_safety": "authenticated_read",
            }
        ],
    )

    bundle = ClientGenerator().write_bundle(analysis, tmp_path)
    report_text = bundle["report"].read_text(encoding="utf-8")
    assert "sequenceDiagram" in report_text
    assert "`pending_capture`" in report_text

    # 2. Spin up a BRAND NEW portal instance #2 (different CSRF, cookies, OTP challenge, bearer)
    app2, state2 = create_portal_app()
    session_adapter = _TestClientRequestsAdapter(TestClient(app2, base_url="https://portal.test"))

    mod = _load_generated_module(bundle["client"])
    client = mod.GeneratedPortalClient(base_url="https://portal.test", session=session_adapter)

    # Public endpoint works without auth
    pub_resp = client.get_public_cause_list_0()
    assert pub_resp.json()["court"] == "Mock High Court"

    # Pending capture endpoint MUST refuse with PendingCaptureError (HTTP 501)
    with pytest.raises(PendingCaptureError) as exc_info:
        client.get_unverified_orders()
    assert exc_info.value.http_status == 501

    # Replay multi-step auth flow (login HTML -> CSRF -> captcha -> login POST -> OTP -> bearer)
    client.get_login_1()
    client.get_captcha_2()
    client.post_auth_login_3()
    client.post_auth_verify_otp_4()

    case_resp = client.get_api_cases_search_5(query_overrides={"cnr": "MHHC020099992026"})
    assert case_resp.json()["cnr"] == "MHHC020099992026"
    assert case_resp.json()["status"] == "Pending"

    # Multipart upload requires confirm_irreversible=True
    with pytest.raises(IrreversibleActionError):
        client.post_api_efiling_upload_6(
            files={"petition_pdf": ("appeal.pdf", b"%PDF-1.4\nhello", "application/pdf")}
        )
    assert len(state2.uploaded_drafts) == 0

    upload_resp = client.post_api_efiling_upload_6(
        files={"petition_pdf": ("appeal.pdf", b"%PDF-1.4\nhello", "application/pdf")},
        confirm_irreversible=True,
    )
    assert upload_resp.json()["draft_id"].startswith("draft_")

    # Irreversible appeal submission MUST block without confirm_irreversible=True
    with pytest.raises(IrreversibleActionError):
        client.post_api_efiling_submit_appeal_7()
    assert len(state2.submitted_appeals) == 0

    submit_resp = client.post_api_efiling_submit_appeal_7(confirm_irreversible=True)
    assert submit_resp.json()["filing_no"] == "APP/1/2026"
    assert len(state2.submitted_appeals) == 1


def test_secret_redacting_filter_scrubs_sensitive_tokens() -> None:
    flt = SecretRedactingFilter()
    record = logging.LogRecord(
        name="test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Authorization: Bearer tok_1234567890 Cookie: portal_sid=abc123 csrf=deadbeef",
        args=(),
        exc_info=None,
    )
    flt.filter(record)
    assert "tok_1234567890" not in record.msg
    assert "portal_sid=abc123" not in record.msg
    assert "deadbeef" not in record.msg
    assert "[REDACTED]" in record.msg
