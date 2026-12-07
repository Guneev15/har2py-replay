"""Token-lineage analyzer, anti-bot detector, and endpoint safety classifier."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from har2py_replay.models import (
    ActionSafety,
    CaptureStatus,
    EndpointSpec,
    FlowAnalysis,
    HarTransaction,
    TokenBinding,
    TokenSourceType,
    TokenTargetType,
)

_MIN_DYNAMIC_TOKEN_LEN = 6
_SENSITIVE_HEADERS = {"cookie", "authorization", "x-csrf-token", "x-xsrf-token"}
_IRREVERSIBLE_HINTS = ("submit", "file-appeal", "efiling", "e-file", "pay", "confirm", "delete")
_AUTH_HINTS = ("login", "signin", "otp", "token", "auth", "verify")
_CAPTCHA_HINTS = ("captcha", "kaptcha", "verify-code")
_OTP_HINTS = ("otp", "totp", "2fa", "sms-code")
_ANTI_BOT_HEADERS = ("cf-ray", "cf-mitigated", "x-akamai-", "x-sucuri-", "x-datadome")


@dataclass(frozen=True)
class _ProducedToken:
    name: str
    value: str
    step: int
    source_type: TokenSourceType
    locator: str


def _redact(value: str) -> str:
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-3:]}"


def _flatten_json(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    """Extract primitive `(dot.path, str_value)` pairs from nested JSON payloads."""
    items: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_path = f"{prefix}.{k}" if prefix else str(k)
            items.extend(_flatten_json(v, key_path))
    elif isinstance(obj, list):
        for idx, v in enumerate(obj[:10]):
            items.extend(_flatten_json(v, f"{prefix}[{idx}]"))
    elif isinstance(obj, (str, int, float)) and obj is not None:
        s = str(obj)
        if len(s) >= _MIN_DYNAMIC_TOKEN_LEN:
            items.append((prefix, s))
    return items


def _extract_produced_tokens(tx: HarTransaction) -> list[_ProducedToken]:
    """Identify session cookies, hidden CSRF inputs, meta tokens, JSON tokens, and headers."""
    produced: list[_ProducedToken] = []

    for c_name, c_val in tx.response_cookies.items():
        if len(c_val) >= 4:
            produced.append(
                _ProducedToken(
                    name=c_name,
                    value=c_val,
                    step=tx.index,
                    source_type=TokenSourceType.SET_COOKIE,
                    locator=f"Set-Cookie:{c_name}",
                )
            )

    for h_name, h_val in tx.response_headers.items():
        lower = h_name.lower()
        if any(tok in lower for tok in ("csrf", "xsrf", "token", "nonce", "authorization")):
            if len(h_val) >= _MIN_DYNAMIC_TOKEN_LEN:
                produced.append(
                    _ProducedToken(
                        name=h_name,
                        value=h_val,
                        step=tx.index,
                        source_type=TokenSourceType.RESPONSE_HEADER,
                        locator=f"Header:{h_name}",
                    )
                )

    text = tx.response_text or ""
    mime = (tx.response_mime_type or "").lower()
    if text and ("html" in mime or text.lstrip().startswith("<")):
        soup = BeautifulSoup(text, "html.parser")
        for inp in soup.find_all("input"):
            name = inp.get("name") or inp.get("id")
            val = inp.get("value")
            inp_type = (inp.get("type") or "").lower()
            if (
                name
                and val
                and (inp_type == "hidden" or "csrf" in name.lower() or "token" in name.lower())
            ):
                if len(str(val)) >= _MIN_DYNAMIC_TOKEN_LEN:
                    produced.append(
                        _ProducedToken(
                            name=str(name),
                            value=str(val),
                            step=tx.index,
                            source_type=TokenSourceType.HTML_INPUT,
                            locator=f"input[name='{name}']",
                        )
                    )
        for meta in soup.find_all("meta"):
            m_name = meta.get("name") or ""
            m_content = meta.get("content") or ""
            if m_name and m_content and ("csrf" in m_name.lower() or "token" in m_name.lower()):
                produced.append(
                    _ProducedToken(
                        name=str(m_name),
                        value=str(m_content),
                        step=tx.index,
                        source_type=TokenSourceType.HTML_META,
                        locator=f"meta[name='{m_name}']",
                    )
                )
    elif text and ("json" in mime or text.lstrip().startswith(("{", "["))):
        try:
            data = json.loads(text)
            for j_path, j_val in _flatten_json(data):
                key_leaf = j_path.split(".")[-1].lower()
                if any(
                    kw in key_leaf
                    for kw in (
                        "token",
                        "csrf",
                        "xsrf",
                        "session",
                        "nonce",
                        "challenge",
                        "id",
                        "otp",
                        "ticket",
                    )
                ):
                    produced.append(
                        _ProducedToken(
                            name=j_path,
                            value=j_val,
                            step=tx.index,
                            source_type=TokenSourceType.JSON_FIELD,
                            locator=f"json:{j_path}",
                        )
                    )
        except json.JSONDecodeError:
            pass

    return produced


def _match_consumed_tokens(
    tx: HarTransaction,
    available_tokens: list[_ProducedToken],
) -> list[TokenBinding]:
    """Match values sent in `tx` against tokens produced by earlier responses."""
    bindings: list[TokenBinding] = []
    seen_edges: set[tuple[int, int, str, str]] = set()

    # Keep latest producer per (value) so rotating tokens link to most recent response.
    latest_by_value: dict[str, _ProducedToken] = {}
    for tok in available_tokens:
        if tok.step < tx.index:
            latest_by_value[tok.value] = tok

    def record(tok: _ProducedToken, target_type: TokenTargetType, locator: str) -> None:
        edge = (tok.step, tx.index, tok.locator, locator)
        if edge in seen_edges:
            return
        seen_edges.add(edge)
        bindings.append(
            TokenBinding(
                token_name=tok.name,
                source_step=tok.step,
                source_type=tok.source_type,
                source_locator=tok.locator,
                target_step=tx.index,
                target_type=target_type,
                target_locator=locator,
                sample_redacted=_redact(tok.value),
            )
        )

    for c_name, c_val in tx.request_cookies.items():
        if c_val in latest_by_value:
            record(latest_by_value[c_val], TokenTargetType.COOKIE_HEADER, f"Cookie:{c_name}")

    for h_name, h_val in tx.request_headers.items():
        if h_name.lower() == "cookie":
            continue
        candidate = h_val
        if candidate.lower().startswith("bearer "):
            candidate = candidate[7:].strip()
        if candidate in latest_by_value:
            record(latest_by_value[candidate], TokenTargetType.REQUEST_HEADER, f"Header:{h_name}")

    for f_name, f_val in tx.form_params.items():
        if f_val in latest_by_value:
            record(latest_by_value[f_val], TokenTargetType.FORM_FIELD, f"form:{f_name}")

    for part in tx.multipart_parts:
        if not part.is_file and part.preview in latest_by_value:
            record(
                latest_by_value[part.preview], TokenTargetType.FORM_FIELD, f"multipart:{part.name}"
            )

    for q_name, q_val in tx.query_params.items():
        if q_val in latest_by_value:
            record(latest_by_value[q_val], TokenTargetType.QUERY_PARAM, f"query:{q_name}")

    if tx.request_text and (tx.request_mime_type or "").lower().find("json") != -1:
        try:
            body = json.loads(tx.request_text)
            for j_path, j_val in _flatten_json(body):
                if j_val in latest_by_value:
                    record(latest_by_value[j_val], TokenTargetType.JSON_FIELD, f"json:{j_path}")
        except json.JSONDecodeError:
            pass

    return bindings


def _make_operation_id(method: str, path: str, index: int) -> str:
    slug = re.sub(r"[^a-z0-9]+", "_", path.lower()).strip("_") or "root"
    return f"{method.lower()}_{slug}_{index}"


def _classify_safety(tx: HarTransaction) -> ActionSafety:
    path_lower = tx.path.lower()
    has_auth = bool(
        tx.request_cookies
        or any(
            k.lower() in {"authorization", "x-csrf-token", "x-xsrf-token"}
            for k in tx.request_headers
        )
    )
    if tx.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if any(h in path_lower for h in _IRREVERSIBLE_HINTS) or tx.multipart_parts:
            return ActionSafety.IRREVERSIBLE_MUTATION
        if any(h in path_lower for h in _AUTH_HINTS):
            return ActionSafety.AUTHENTICATED_READ
        return ActionSafety.IRREVERSIBLE_MUTATION
    if has_auth:
        return ActionSafety.AUTHENTICATED_READ
    return ActionSafety.PUBLIC_READ


def _determine_capture_status(tx: HarTransaction) -> tuple[CaptureStatus, list[str]]:
    """Determine if an endpoint's response shape is actually verified in the capture."""
    notes: list[str] = []
    if tx.response_status == 0:
        notes.append("No HTTP response recorded in HAR; marking pending_capture.")
        return CaptureStatus.PENDING_CAPTURE, notes
    if tx.response_status >= 400:
        notes.append(
            f"Captured HTTP {tx.response_status}; response shape for success path is unconfirmed."
        )
        return CaptureStatus.PENDING_CAPTURE, notes
    if tx.response_status in {200, 201, 202} and not (tx.response_text or "").strip():
        # Binary/image captcha responses or empty 204 are valid only if content-type is image/204
        mime = (tx.response_mime_type or "").lower()
        if not mime.startswith("image/") and tx.response_status != 204:
            notes.append("2xx status without response body text in HAR; marking pending_capture.")
            return CaptureStatus.PENDING_CAPTURE, notes
    return CaptureStatus.VERIFIED, notes


def _extract_json_keys(tx: HarTransaction) -> list[str]:
    text = (tx.response_text or "").strip()
    if not text or not text.startswith("{"):
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict):
            return sorted(str(k) for k in parsed.keys())
    except json.JSONDecodeError:
        pass
    return []


class FlowAnalyzer:
    """Analyzes normalized HAR transactions into a session & token dependency graph."""

    def analyze(
        self,
        transactions: list[HarTransaction],
        total_raw_entries: int | None = None,
        extra_pending_endpoints: list[dict[str, str]] | None = None,
    ) -> FlowAnalysis:
        """Build token bindings, endpoint classifications, and anti-bot diagnostics."""
        if not transactions:
            raise ValueError("Cannot analyze an empty transaction list.")

        first_url = urlparse(transactions[0].url)
        base_url = f"{first_url.scheme}://{first_url.netloc}" if first_url.netloc else ""

        produced_tokens: list[_ProducedToken] = []
        all_bindings: list[TokenBinding] = []
        endpoints: list[EndpointSpec] = []
        anti_bot_signals: set[str] = set()
        warnings: list[str] = []

        for tx in transactions:
            bindings = _match_consumed_tokens(tx, produced_tokens)
            all_bindings.extend(bindings)

            produced_now = _extract_produced_tokens(tx)
            produced_tokens.extend(produced_now)

            # Inspect anti-bot & browser-origin header requirements
            req_headers_lower = {k.lower(): v for k, v in tx.request_headers.items()}
            requires_headers: dict[str, str] = {}
            for important in ("origin", "referer", "user-agent", "x-requested-with"):
                if important in req_headers_lower:
                    requires_headers[important] = req_headers_lower[important]

            for h_name in tx.response_headers:
                h_lower = h_name.lower()
                if any(sig in h_lower for sig in _ANTI_BOT_HEADERS):
                    anti_bot_signals.add(f"Detected {h_name} header on step {tx.index} ({tx.path})")

            if tx.response_status == 403:
                warnings.append(
                    f"Step {tx.index} ({tx.method} {tx.path}) returned HTTP 403 — check Origin/Referer/User-Agent, CSRF token, or TLS/WAF IP block."
                )

            status, notes = _determine_capture_status(tx)
            safety = _classify_safety(tx)
            path_lower = tx.path.lower()
            captcha_detected = any(h in path_lower for h in _CAPTCHA_HINTS) or any(
                "captcha" in k.lower()
                for k in (*tx.form_params.keys(), *(p.name for p in tx.multipart_parts))
            )
            otp_detected = any(h in path_lower for h in _OTP_HINTS) or any(
                "otp" in k.lower() for k in tx.form_params.keys()
            )

            endpoints.append(
                EndpointSpec(
                    step_index=tx.index,
                    operation_id=_make_operation_id(tx.method, tx.path, tx.index),
                    method=tx.method,
                    path=tx.path,
                    capture_status=status,
                    action_safety=safety,
                    requires_cookies=sorted(tx.request_cookies.keys()),
                    requires_headers=requires_headers,
                    dynamic_bindings=bindings,
                    uses_multipart=bool(tx.multipart_parts),
                    captcha_detected=captcha_detected,
                    otp_detected=otp_detected,
                    response_schema_keys=_extract_json_keys(tx),
                    notes=notes,
                )
            )

        for pending in extra_pending_endpoints or []:
            p_method = str(pending.get("method", "GET")).upper()
            p_path = str(pending.get("path", "/unknown"))
            endpoints.append(
                EndpointSpec(
                    step_index=None,
                    operation_id=str(
                        pending.get("operation_id")
                        or _make_operation_id(p_method, p_path, len(endpoints))
                    ),
                    method=p_method,
                    path=p_path,
                    capture_status=CaptureStatus.PENDING_CAPTURE,
                    action_safety=ActionSafety(
                        pending.get("action_safety", ActionSafety.AUTHENTICATED_READ.value)
                    ),
                    notes=[
                        pending.get("note")
                        or "Declared in portal manifest without a verified HAR response; code refuses to fabricate shape."
                    ],
                )
            )

        return FlowAnalysis(
            base_url=base_url,
            total_raw_entries=total_raw_entries
            if total_raw_entries is not None
            else len(transactions),
            filtered_transactions=transactions,
            endpoints=endpoints,
            bindings=all_bindings,
            anti_bot_signals=sorted(anti_bot_signals),
            warnings=warnings,
            metadata={
                "verified_count": sum(
                    1 for e in endpoints if e.capture_status == CaptureStatus.VERIFIED
                ),
                "pending_capture_count": sum(
                    1 for e in endpoints if e.capture_status == CaptureStatus.PENDING_CAPTURE
                ),
                "irreversible_count": sum(
                    1 for e in endpoints if e.action_safety == ActionSafety.IRREVERSIBLE_MUTATION
                ),
            },
        )
