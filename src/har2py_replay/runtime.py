"""Runtime primitives for generated replay clients: honest errors, safety guards, and secret-safe logging."""

from __future__ import annotations

import functools
import logging
import re
from collections.abc import Callable
from typing import Any, ParamSpec, TypeVar

from bs4 import BeautifulSoup

P = ParamSpec("P")
R = TypeVar("R")

_SECRET_PATTERNS = [
    re.compile(r"(Authorization[\"']?\s*[:=]\s*[\"']?(?:Bearer\s+)?)[^\s\"',;]+", re.IGNORECASE),
    re.compile(r"((?:Cookie|Set-Cookie)[\"']?\s*[:=]\s*)[^\r\n]+", re.IGNORECASE),
    re.compile(
        r"((?:csrf|xsrf|password|otp|secret|token)[\"']?\s*[:=]\s*[\"']?)[^\"'\s,&}]+",
        re.IGNORECASE,
    ),
]


class PendingCaptureError(NotImplementedError):
    """Raised whenever code attempts to invoke an endpoint without a verified live response shape."""

    http_status: int = 501

    def __init__(self, operation_id: str, path: str, reason: str = "") -> None:
        detail = f" ({reason})" if reason else ""
        super().__init__(
            f"Endpoint '{operation_id}' [{path}] is marked 'pending_capture'{detail}. "
            "Refusing to guess or stub response shape (HTTP 501)."
        )
        self.operation_id = operation_id
        self.path = path


class IrreversibleActionError(PermissionError):
    """Raised when an irreversible state-mutating endpoint is called without explicit confirmation."""

    def __init__(self, operation_id: str, path: str) -> None:
        super().__init__(
            f"Irreversible action '{operation_id}' [{path}] blocked. "
            "Pass confirm_irreversible=True after verifying request payload and user intent."
        )


def irreversible_action(operation_id: str, path: str) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Decorator enforcing `confirm_irreversible=True` on irreversible mutations (e.g. e-filing)."""

    def decorator(fn: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(fn)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            confirmed = kwargs.get("confirm_irreversible", False)
            if confirmed is not True:
                raise IrreversibleActionError(operation_id, path)
            return fn(*args, **kwargs)

        return wrapper

    return decorator


class SecretRedactingFilter(logging.Filter):
    """Logging filter that scrubs cookies, bearer tokens, CSRF tokens, passwords, and OTPs."""

    @staticmethod
    def redact_text(text: str) -> str:
        scrubbed = text
        for pattern in _SECRET_PATTERNS:
            scrubbed = pattern.sub(r"\1[REDACTED]", scrubbed)
        return scrubbed

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = self.redact_text(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: self.redact_text(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    self.redact_text(a) if isinstance(a, str) else a for a in record.args
                )
        return True


def extract_html_input(html: str, name: str) -> str:
    """Extract a hidden/named `<input>` value from HTML using BeautifulSoup."""
    soup = BeautifulSoup(html, "html.parser")
    el = soup.find("input", attrs={"name": name})
    if el is None or not el.get("value"):
        raise ValueError(f"Expected HTML input[name='{name}'] not found in response.")
    return str(el["value"])


def extract_json_path(data: Any, path: str) -> Any:
    """Traverse a dot-separated JSON path such as `data.session_token`."""
    current = data
    for segment in path.split("."):
        if isinstance(current, dict) and segment in current:
            current = current[segment]
        else:
            raise KeyError(f"JSON path '{path}' missing segment '{segment}'.")
    return current


class PortalSessionClient:
    """Base HTTP session client enforcing Referer/Origin headers, cookie persistence, and redaction."""

    def __init__(
        self,
        base_url: str,
        *,
        user_agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        timeout_seconds: float = 15.0,
        session: Any | None = None,
    ) -> None:
        import requests

        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", user_agent)
        self.tokens: dict[str, str] = {}
        self.logger = logging.getLogger(self.__class__.__name__)
        if not any(isinstance(f, SecretRedactingFilter) for f in self.logger.filters):
            self.logger.addFilter(SecretRedactingFilter())

    def url_for(self, path: str) -> str:
        if path.startswith("http://") or path.startswith("https://"):
            return path
        return f"{self.base_url}{path if path.startswith('/') else '/' + path}"
