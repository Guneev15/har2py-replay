"""HAR 1.2 parser and static-noise filter."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

from har2py_replay.models import HarTransaction, MultipartPart

_STATIC_EXTENSIONS = (
    ".css",
    ".js",
    ".mjs",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".svg",
    ".ico",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".map",
)

_CAPTCHA_PATH_HINTS = ("captcha", "verify-code", "kaptcha", "securimage")


def _headers_list_to_dict(headers: list[dict[str, Any]] | None) -> dict[str, str]:
    """Convert HAR header arrays into a normalized dictionary preserving first casing."""
    result: dict[str, str] = {}
    for item in headers or []:
        name = str(item.get("name", "")).strip()
        value = str(item.get("value", ""))
        if not name or name.startswith(":"):
            continue
        if name in result:
            result[name] = f"{result[name]}; {value}"
        else:
            result[name] = value
    return result


def _cookies_list_to_dict(cookies: list[dict[str, Any]] | None) -> dict[str, str]:
    """Convert HAR cookie arrays into a `{name: value}` mapping."""
    result: dict[str, str] = {}
    for item in cookies or []:
        name = str(item.get("name", "")).strip()
        if name:
            result[name] = str(item.get("value", ""))
    return result


def _parse_cookie_header(cookie_header: str) -> dict[str, str]:
    """Fallback parser when HAR omits `request.cookies` and only sends `Cookie` header."""
    cookies: dict[str, str] = {}
    for part in cookie_header.split(";"):
        if "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            cookies[name] = value.strip()
    return cookies


def _parse_set_cookie_headers(headers: list[dict[str, Any]] | None) -> dict[str, str]:
    """Extract cookie name/value pairs from raw `Set-Cookie` response headers."""
    cookies: dict[str, str] = {}
    for item in headers or []:
        if str(item.get("name", "")).lower() != "set-cookie":
            continue
        raw_val = str(item.get("value", ""))
        first_pair = raw_val.split(";", 1)[0]
        if "=" in first_pair:
            name, value = first_pair.split("=", 1)
            cookies[name.strip()] = value.strip()
    return cookies


def _parse_raw_multipart(body: str, content_type: str) -> list[MultipartPart]:
    """Parse raw `multipart/form-data` bodies when HAR `postData.params` is absent."""
    match = re.search(r"boundary=([^\s;]+)", content_type, flags=re.IGNORECASE)
    if not match:
        return []
    boundary = match.group(1).strip('"')
    sections = body.split(f"--{boundary}")
    parts: list[MultipartPart] = []
    for section in sections:
        stripped = section.strip()
        if not stripped or stripped == "--":
            continue
        if "\r\n\r\n" in section:
            raw_headers, payload = section.split("\r\n\r\n", 1)
        elif "\n\n" in section:
            raw_headers, payload = section.split("\n\n", 1)
        else:
            continue
        disp_match = re.search(
            r'Content-Disposition:\s*form-data;\s*name="([^"]+)"(?:;\s*filename="([^"]+)")?',
            raw_headers,
            flags=re.IGNORECASE,
        )
        if not disp_match:
            continue
        ct_match = re.search(r"Content-Type:\s*([^\r\n]+)", raw_headers, flags=re.IGNORECASE)
        payload_clean = payload.rstrip("\r\n")
        filename = disp_match.group(2)
        parts.append(
            MultipartPart(
                name=disp_match.group(1),
                filename=filename,
                content_type=ct_match.group(1).strip() if ct_match else None,
                is_file=filename is not None,
                preview=payload_clean[:80],
            )
        )
    return parts


def _is_noise_entry(url: str, resource_type: str | None, mime_type: str | None) -> bool:
    """Filter static assets while preserving API calls, HTML documents, and CAPTCHA images."""
    parsed = urlparse(url)
    path_lower = parsed.path.lower()
    if any(hint in path_lower for hint in _CAPTCHA_PATH_HINTS):
        return False
    if resource_type in {"stylesheet", "font"}:
        return True
    if any(path_lower.endswith(ext) for ext in _STATIC_EXTENSIONS):
        return True
    if mime_type and any(
        mime_type.lower().startswith(prefix) for prefix in ("text/css", "font/", "application/font")
    ):
        return True
    return False


def parse_har_payload(
    payload: dict[str, Any],
    *,
    include_static: bool = False,
) -> tuple[list[HarTransaction], int]:
    """Parse a loaded HAR 1.2 JSON dictionary into normalized `HarTransaction` items."""
    log = payload.get("log")
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ValueError("Invalid HAR 1.2 payload: missing 'log.entries' list.")

    raw_entries: list[dict[str, Any]] = log["entries"]
    transactions: list[HarTransaction] = []

    for entry in raw_entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        url = str(req.get("url", ""))
        if not url:
            continue

        resource_type = entry.get("_resourceType")
        resp_content = resp.get("content") or {}
        resp_mime = resp_content.get("mimeType")
        if not include_static and _is_noise_entry(url, resource_type, resp_mime):
            continue

        parsed_url = urlparse(url)
        query_params = {
            item["name"]: item.get("value", "")
            for item in (req.get("queryString") or [])
            if item.get("name")
        }
        if not query_params and parsed_url.query:
            query_params = dict(parse_qsl(parsed_url.query, keep_blank_values=True))

        req_headers = _headers_list_to_dict(req.get("headers"))
        req_cookies = _cookies_list_to_dict(req.get("cookies"))
        if not req_cookies:
            for h_name, h_val in req_headers.items():
                if h_name.lower() == "cookie":
                    req_cookies = _parse_cookie_header(h_val)
                    break

        post_data = req.get("postData") or {}
        req_mime = post_data.get("mimeType") or next(
            (v for k, v in req_headers.items() if k.lower() == "content-type"),
            None,
        )
        req_text = post_data.get("text")
        form_params: dict[str, str] = {}
        multipart_parts: list[MultipartPart] = []

        if isinstance(post_data.get("params"), list) and post_data["params"]:
            for p in post_data["params"]:
                p_name = str(p.get("name", ""))
                if not p_name:
                    continue
                if req_mime and "multipart/form-data" in req_mime.lower():
                    multipart_parts.append(
                        MultipartPart(
                            name=p_name,
                            filename=p.get("fileName"),
                            content_type=p.get("contentType"),
                            is_file=p.get("fileName") is not None,
                            preview=str(p.get("value", ""))[:80],
                        )
                    )
                else:
                    form_params[p_name] = str(p.get("value", ""))
        elif req_text and req_mime:
            mime_lower = req_mime.lower()
            if "application/x-www-form-urlencoded" in mime_lower:
                form_params = dict(parse_qsl(req_text, keep_blank_values=True))
            elif "multipart/form-data" in mime_lower:
                multipart_parts = _parse_raw_multipart(req_text, req_mime)

        resp_headers = _headers_list_to_dict(resp.get("headers"))
        resp_cookies = _cookies_list_to_dict(resp.get("cookies"))
        if not resp_cookies:
            resp_cookies = _parse_set_cookie_headers(resp.get("headers"))

        transactions.append(
            HarTransaction(
                index=len(transactions),
                started_at=str(entry.get("startedDateTime", "")),
                method=str(req.get("method", "GET")).upper(),
                url=url,
                path=parsed_url.path or "/",
                query_params=query_params,
                request_headers=req_headers,
                request_cookies=req_cookies,
                request_mime_type=req_mime,
                request_text=req_text,
                form_params=form_params,
                multipart_parts=multipart_parts,
                response_status=int(resp.get("status", 0) or 0),
                response_headers=resp_headers,
                response_cookies=resp_cookies,
                response_mime_type=resp_mime,
                response_text=resp_content.get("text"),
                response_encoding=resp_content.get("encoding"),
                resource_type=resource_type,
                time_ms=float(entry.get("time", 0.0) or 0.0),
            )
        )

    return transactions, len(raw_entries)


def parse_har_file(
    path: str | Path, *, include_static: bool = False
) -> tuple[list[HarTransaction], int]:
    """Load and parse a `.har` file from disk."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return parse_har_payload(raw, include_static=include_static)
