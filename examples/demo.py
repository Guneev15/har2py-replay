"""Self-contained live demo for har2py-replay."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from fastapi.testclient import TestClient

from har2py_replay.analyzer import FlowAnalyzer
from har2py_replay.codegen import ClientGenerator
from har2py_replay.parser import parse_har_payload
from har2py_replay.runtime import IrreversibleActionError, PendingCaptureError
from tests.har_recorder import record_portal_har
from tests.target_portal import create_portal_app


class _TestClientAdapter:
    headers: dict[str, str] = {}

    def __init__(self, client: TestClient) -> None:
        self._client = client

    def request(self, method: str, url: str, **kwargs: Any) -> Any:
        kwargs.pop("timeout", None)
        return self._client.request(method, url, **kwargs)


def main() -> None:
    har = record_portal_har()
    transactions, total_raw = parse_har_payload(har)
    analysis = FlowAnalyzer().analyze(
        transactions,
        total_raw_entries=total_raw,
        extra_pending_endpoints=[
            {
                "operation_id": "get_orders_unverified",
                "method": "GET",
                "path": "/api/cases/orders",
                "action_safety": "authenticated_read",
            }
        ],
    )

    print(f"Base URL: {analysis.base_url}")
    print(f"Filtered transactions: {len(analysis.filtered_transactions)} / {analysis.total_raw_entries} raw")
    print(f"Discovered dynamic token bindings: {len(analysis.bindings)}")
    for b in analysis.bindings:
        print(f"  step {b.source_step} ({b.source_locator}) -> step {b.target_step} ({b.target_locator})")

    with tempfile.TemporaryDirectory() as tmp:
        bundle = ClientGenerator().write_bundle(analysis, Path(tmp))
        spec = importlib.util.spec_from_file_location("generated_client", bundle["client"])
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        app, state = create_portal_app()
        client = mod.GeneratedPortalClient(
            base_url="https://portal.test",
            session=_TestClientAdapter(TestClient(app, base_url="https://portal.test")),
        )

        print("\n1) Public read:", client.get_public_cause_list_0().json())
        try:
            client.get_orders_unverified()
        except PendingCaptureError as exc:
            print(f"2) Pending capture (HTTP {exc.http_status}):", exc)

        client.get_login_1()
        client.get_captcha_2()
        client.post_auth_login_3()
        client.post_auth_verify_otp_4()
        print(
            "3) Authenticated case lookup:",
            json.dumps(client.get_api_cases_search_5(query_overrides={"cnr": "DLHC010099992026"}).json()),
        )

        try:
            client.post_api_efiling_submit_appeal_7()
        except IrreversibleActionError as exc:
            print("4) Irreversible guard blocked:", exc)
        print("Submitted appeals count in target portal:", len(state.submitted_appeals))


if __name__ == "__main__":
    main()
