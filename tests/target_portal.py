"""Realistic login-gated tribunal/e-filing FastAPI target portal for offline HAR recording & replay tests."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Annotated, Any

from fastapi import (
    Cookie,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import HTMLResponse, JSONResponse


@dataclass
class PortalState:
    sessions: dict[str, dict[str, Any]] = field(default_factory=dict)
    submitted_appeals: list[dict[str, Any]] = field(default_factory=list)
    uploaded_drafts: dict[str, bytes] = field(default_factory=dict)


def create_portal_app() -> tuple[FastAPI, PortalState]:
    app = FastAPI(title="Mock Tribunal Portal")
    state = PortalState()

    def _require_browser_headers(request: Request) -> None:
        origin = request.headers.get("origin")
        referer = request.headers.get("referer")
        ua = request.headers.get("user-agent", "")
        if not ua or "python-requests" in ua.lower():
            raise HTTPException(status_code=403, detail="Blocked User-Agent")
        if origin != "https://portal.test" or not (referer or "").startswith("https://portal.test"):
            raise HTTPException(status_code=403, detail="CSRF Origin/Referer check failed")

    @app.get("/static/app.css")
    def static_css() -> Response:
        return Response(content="body { font-family: sans-serif; }", media_type="text/css")

    @app.get("/public/cause-list")
    def public_cause_list() -> dict[str, Any]:
        return {
            "court": "Mock High Court",
            "items": [{"case_no": "WP/101/2026", "court_room": "3"}],
        }

    @app.get("/login", response_class=HTMLResponse)
    def login_page() -> HTMLResponse:
        sid = f"sid_{secrets.token_hex(8)}"
        csrf = f"csrf_{secrets.token_hex(10)}"
        state.sessions[sid] = {
            "csrf": csrf,
            "captcha_answer": "AB7K",
            "otp_code": "482910",
            "authenticated": False,
            "bearer": None,
        }
        html = f"""
        <html><body>
          <form method="post" action="/auth/login">
            <input type="hidden" name="_csrf_token" value="{csrf}" />
            <input type="text" name="username" />
          </form>
        </body></html>
        """
        resp = HTMLResponse(content=html)
        resp.set_cookie("portal_sid", sid, httponly=True, samesite="lax")
        return resp

    @app.get("/captcha")
    def get_captcha(portal_sid: str | None = Cookie(default=None)) -> Response:
        if not portal_sid or portal_sid not in state.sessions:
            raise HTTPException(status_code=403, detail="Missing session cookie")
        challenge_id = f"cap_{secrets.token_hex(6)}"
        state.sessions[portal_sid]["captcha_challenge_id"] = challenge_id
        # Minimal 1x1 PNG header bytes for offline testing
        png_stub = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
        return Response(
            content=png_stub,
            media_type="image/png",
            headers={"X-Captcha-Challenge-Id": challenge_id},
        )

    @app.post("/auth/login")
    def login_submit(
        request: Request,
        username: Annotated[str, Form()],
        password: Annotated[str, Form()],
        csrf_token: Annotated[str, Form(alias="_csrf_token")],
        captcha_text: Annotated[str, Form()],
        portal_sid: Annotated[str | None, Cookie()] = None,
    ) -> JSONResponse:
        _require_browser_headers(request)
        sess = state.sessions.get(portal_sid or "")
        if not sess or sess["csrf"] != csrf_token:
            raise HTTPException(status_code=403, detail="Invalid CSRF token or session")
        if captcha_text != sess["captcha_answer"]:
            raise HTTPException(status_code=400, detail="Invalid captcha")
        if username != "adv_mehta" or password != "s3cr3t!":
            raise HTTPException(status_code=401, detail="Invalid credentials")

        otp_challenge = f"otp_{secrets.token_hex(8)}"
        sess["otp_challenge_id"] = otp_challenge
        return JSONResponse({"status": "otp_sent", "otp_challenge_id": otp_challenge})

    @app.post("/auth/verify-otp")
    def verify_otp(
        request: Request,
        payload: dict[str, str],
        portal_sid: str | None = Cookie(default=None),
    ) -> JSONResponse:
        _require_browser_headers(request)
        sess = state.sessions.get(portal_sid or "")
        if not sess or payload.get("otp_challenge_id") != sess.get("otp_challenge_id"):
            raise HTTPException(status_code=403, detail="Invalid OTP challenge")
        if payload.get("otp") != sess["otp_code"]:
            raise HTTPException(status_code=401, detail="Wrong OTP")

        bearer = f"tok_{secrets.token_hex(12)}"
        sess["authenticated"] = True
        sess["bearer"] = bearer
        return JSONResponse({"status": "authenticated", "bearer_token": bearer})

    @app.get("/api/cases/search")
    def search_case(
        cnr: str,
        portal_sid: str | None = Cookie(default=None),
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        sess = state.sessions.get(portal_sid or "")
        if not sess or not sess["authenticated"]:
            raise HTTPException(status_code=401, detail="Session not authenticated")
        if authorization != f"Bearer {sess['bearer']}":
            raise HTTPException(status_code=403, detail="Invalid Bearer token")
        return JSONResponse(
            {
                "cnr": cnr,
                "status": "Pending",
                "next_hearing": "2027-01-18",
                "bench": "Court No. 4",
            }
        )

    @app.post("/api/efiling/upload")
    async def upload_petition(
        request: Request,
        csrf_token: Annotated[str, Form(alias="_csrf_token")],
        case_title: Annotated[str, Form()],
        petition_pdf: Annotated[UploadFile, File()],
        portal_sid: Annotated[str | None, Cookie()] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        _require_browser_headers(request)
        sess = state.sessions.get(portal_sid or "")
        if not sess or not sess["authenticated"] or authorization != f"Bearer {sess['bearer']}":
            raise HTTPException(status_code=401, detail="Unauthenticated")
        if csrf_token != sess["csrf"]:
            raise HTTPException(status_code=403, detail="Invalid CSRF token")
        raw = await petition_pdf.read()
        draft_id = f"draft_{secrets.token_hex(6)}"
        state.uploaded_drafts[draft_id] = raw
        return JSONResponse({"draft_id": draft_id, "bytes": len(raw), "title": case_title})

    @app.post("/api/efiling/submit-appeal")
    def submit_appeal(
        request: Request,
        payload: dict[str, str],
        portal_sid: str | None = Cookie(default=None),
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_browser_headers(request)
        sess = state.sessions.get(portal_sid or "")
        if not sess or not sess["authenticated"] or authorization != f"Bearer {sess['bearer']}":
            raise HTTPException(status_code=401, detail="Unauthenticated")
        draft_id = payload.get("draft_id", "")
        if draft_id not in state.uploaded_drafts:
            raise HTTPException(status_code=404, detail="Draft not found")
        filing_no = f"APP/{len(state.submitted_appeals) + 1}/2026"
        state.submitted_appeals.append({"filing_no": filing_no, "draft_id": draft_id})
        return JSONResponse({"filing_no": filing_no, "irreversible": True})

    return app, state
