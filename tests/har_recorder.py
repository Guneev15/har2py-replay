"""HAR 1.2 recorder that captures a real multi-step session against an httpx/TestClient ASGI app."""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import parse_qsl, urlparse

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from tests.target_portal import create_portal_app


def _to_har_headers(headers: dict[str, str]) -> list[dict[str, str]]:
    return [{"name": k, "value": v} for k, v in headers.items()]


def _record_entry(
    method: str,
    url: str,
    req_headers: dict[str, str],
    req_cookies: dict[str, str],
    post_data: dict[str, Any] | None,
    resp: Any,
    resource_type: str = "xhr",
) -> dict[str, Any]:
    parsed = urlparse(url)
    query_list = [{"name": k, "value": v} for k, v in parse_qsl(parsed.query)]

    resp_headers = [{"name": k, "value": v} for k, v in resp.headers.multi_items()]
    resp_cookies = [{"name": k, "value": v} for k, v in resp.cookies.items()]

    mime = resp.headers.get("content-type", "application/octet-stream").split(";")[0].strip()
    if mime.startswith("image/"):
        content = {
            "size": len(resp.content),
            "mimeType": mime,
            "text": base64.b64encode(resp.content).decode("ascii"),
            "encoding": "base64",
        }
    else:
        content = {
            "size": len(resp.content),
            "mimeType": mime,
            "text": resp.text,
        }

    req_obj: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": "HTTP/1.1",
        "headers": _to_har_headers(req_headers),
        "queryString": query_list,
        "cookies": [{"name": k, "value": v} for k, v in req_cookies.items()],
    }
    if post_data is not None:
        req_obj["postData"] = post_data

    return {
        "startedDateTime": "2026-12-07T11:30:00.000Z",
        "time": 12.5,
        "_resourceType": resource_type,
        "request": req_obj,
        "response": {
            "status": resp.status_code,
            "statusText": "OK" if resp.status_code < 400 else "ERR",
            "headers": resp_headers,
            "cookies": resp_cookies,
            "content": content,
        },
    }


def record_portal_har() -> dict[str, Any]:
    """Execute a genuine multi-step browser-like flow against `target_portal` and emit HAR 1.2 JSON."""
    app, _state = create_portal_app()
    client = TestClient(app, base_url="https://portal.test")
    entries: list[dict[str, Any]] = []
    browser_ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0.0.0"

    # 0. Static stylesheet (should be filtered as noise)
    r_css = client.get("/static/app.css", headers={"User-Agent": browser_ua})
    entries.append(
        _record_entry(
            "GET",
            "https://portal.test/static/app.css",
            {"User-Agent": browser_ua},
            {},
            None,
            r_css,
            resource_type="stylesheet",
        )
    )

    # 1. Public read
    r_pub = client.get("/public/cause-list", headers={"User-Agent": browser_ua})
    entries.append(
        _record_entry(
            "GET",
            "https://portal.test/public/cause-list",
            {"User-Agent": browser_ua},
            {},
            None,
            r_pub,
            resource_type="xhr",
        )
    )

    # 2. Fetch login page (sets cookie + hidden CSRF)
    r_login_page = client.get("/login", headers={"User-Agent": browser_ua})
    entries.append(
        _record_entry(
            "GET",
            "https://portal.test/login",
            {"User-Agent": browser_ua},
            {},
            None,
            r_login_page,
            resource_type="document",
        )
    )
    soup = BeautifulSoup(r_login_page.text, "html.parser")
    csrf_token = str(soup.find("input", {"name": "_csrf_token"})["value"])
    sid = r_login_page.cookies["portal_sid"]

    # 3. Fetch captcha image
    r_cap = client.get("/captcha", headers={"User-Agent": browser_ua})
    entries.append(
        _record_entry(
            "GET",
            "https://portal.test/captcha",
            {"User-Agent": browser_ua, "Referer": "https://portal.test/login"},
            {"portal_sid": sid},
            None,
            r_cap,
            resource_type="image",
        )
    )

    # 4. Submit login with CSRF + cookie + captcha + Origin/Referer
    login_headers = {
        "User-Agent": browser_ua,
        "Origin": "https://portal.test",
        "Referer": "https://portal.test/login",
    }
    login_form = {
        "username": "adv_mehta",
        "password": "s3cr3t!",
        "_csrf_token": csrf_token,
        "captcha_text": "AB7K",
    }
    r_login = client.post("/auth/login", headers=login_headers, data=login_form)
    entries.append(
        _record_entry(
            "POST",
            "https://portal.test/auth/login",
            login_headers,
            {"portal_sid": sid},
            {
                "mimeType": "application/x-www-form-urlencoded",
                "params": [{"name": k, "value": v} for k, v in login_form.items()],
            },
            r_login,
        )
    )
    otp_challenge_id = r_login.json()["otp_challenge_id"]

    # 5. Verify OTP -> obtain bearer token
    otp_payload = {"otp_challenge_id": otp_challenge_id, "otp": "482910"}
    r_otp = client.post("/auth/verify-otp", headers=login_headers, json=otp_payload)
    entries.append(
        _record_entry(
            "POST",
            "https://portal.test/auth/verify-otp",
            {**login_headers, "Content-Type": "application/json"},
            {"portal_sid": sid},
            {"mimeType": "application/json", "text": json.dumps(otp_payload)},
            r_otp,
        )
    )
    bearer_token = r_otp.json()["bearer_token"]

    # 6. Authenticated case search
    auth_headers = {
        "User-Agent": browser_ua,
        "Authorization": f"Bearer {bearer_token}",
        "Referer": "https://portal.test/dashboard",
    }
    r_search = client.get("/api/cases/search?cnr=DLHC010012342026", headers=auth_headers)
    entries.append(
        _record_entry(
            "GET",
            "https://portal.test/api/cases/search?cnr=DLHC010012342026",
            auth_headers,
            {"portal_sid": sid},
            None,
            r_search,
        )
    )

    # 7. Multipart PDF upload
    upload_headers = {
        "User-Agent": browser_ua,
        "Origin": "https://portal.test",
        "Referer": "https://portal.test/efiling",
        "Authorization": f"Bearer {bearer_token}",
    }
    r_upload = client.post(
        "/api/efiling/upload",
        headers=upload_headers,
        data={"_csrf_token": csrf_token, "case_title": "Mehta vs Union"},
        files={"petition_pdf": ("petition.pdf", b"%PDF-1.4\n%stub\n", "application/pdf")},
    )
    entries.append(
        _record_entry(
            "POST",
            "https://portal.test/api/efiling/upload",
            upload_headers,
            {"portal_sid": sid},
            {
                "mimeType": "multipart/form-data",
                "params": [
                    {"name": "_csrf_token", "value": csrf_token},
                    {"name": "case_title", "value": "Mehta vs Union"},
                    {
                        "name": "petition_pdf",
                        "fileName": "petition.pdf",
                        "contentType": "application/pdf",
                        "value": "%PDF-1.4",
                    },
                ],
            },
            r_upload,
        )
    )
    draft_id = r_upload.json()["draft_id"]

    # 8. Irreversible appeal submission
    submit_payload = {"draft_id": draft_id}
    r_submit = client.post(
        "/api/efiling/submit-appeal",
        headers={**upload_headers, "Content-Type": "application/json"},
        json=submit_payload,
    )
    entries.append(
        _record_entry(
            "POST",
            "https://portal.test/api/efiling/submit-appeal",
            {**upload_headers, "Content-Type": "application/json"},
            {"portal_sid": sid},
            {"mimeType": "application/json", "text": json.dumps(submit_payload)},
            r_submit,
        )
    )

    return {
        "log": {
            "version": "1.2",
            "creator": {"name": "har_recorder", "version": "1.0"},
            "entries": entries,
        }
    }
