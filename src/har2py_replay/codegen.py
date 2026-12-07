"""Code generator for Python replay clients and Mermaid API sequence reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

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


def _py_repr(val: Any) -> str:
    return repr(val)


def _sanitize_ident(name: str) -> str:
    out = "".join(ch if ch.isalnum() or ch == "_" else "_" for ch in name)
    if not out or out[0].isdigit():
        out = f"tok_{out}"
    return out


class ClientGenerator:
    """Generates an honest, executable Python client and Mermaid sequence report from a `FlowAnalysis`."""

    def render_mermaid_report(self, analysis: FlowAnalysis) -> str:
        """Produce a Markdown report with a Mermaid sequence diagram and endpoint contract table."""
        lines: list[str] = [
            "# HAR Reverse-Engineering Flow Report",
            "",
            f"- **Base URL**: `{analysis.base_url}`",
            f"- **Raw HAR Entries**: {analysis.total_raw_entries}",
            f"- **Filtered API/Doc Steps**: {len(analysis.filtered_transactions)}",
            f"- **Verified Endpoints**: {analysis.metadata.get('verified_count', 0)}",
            f"- **Pending Capture Endpoints**: {analysis.metadata.get('pending_capture_count', 0)}",
            f"- **Irreversible Actions Guarded**: {analysis.metadata.get('irreversible_count', 0)}",
            "",
            "## API Sequence Diagram",
            "",
            "```mermaid",
            "sequenceDiagram",
            "    participant Client as Python Replay Client",
            "    participant Portal as Target Portal",
        ]

        tx_by_step = {tx.index: tx for tx in analysis.filtered_transactions}
        bindings_by_target: dict[int, list[TokenBinding]] = {}
        for b in analysis.bindings:
            bindings_by_target.setdefault(b.target_step, []).append(b)

        for ep in analysis.endpoints:
            if ep.step_index is None:
                continue
            tx = tx_by_step[ep.step_index]
            step_bindings = bindings_by_target.get(ep.step_index, [])
            binding_note = ""
            if step_bindings:
                names = ", ".join(b.token_name for b in step_bindings[:3])
                binding_note = f" [uses: {names}]"
            safety_tag = (
                " [IRREVERSIBLE]" if ep.action_safety == ActionSafety.IRREVERSIBLE_MUTATION else ""
            )
            lines.append(
                f"    Client->>Portal: [{ep.step_index}] {ep.method} {ep.path}{binding_note}{safety_tag}"
            )
            status_tag = (
                "verified" if ep.capture_status == CaptureStatus.VERIFIED else "pending_capture"
            )
            lines.append(f"    Portal-->>Client: HTTP {tx.response_status} ({status_tag})")

        lines.extend(
            [
                "```",
                "",
                "## Endpoint Manifest (`verified` vs `pending_capture`)",
                "",
                "| Step | Operation | Method | Path | Status | Safety |",
                "|------|-----------|--------|------|--------|--------|",
            ]
        )
        for ep in analysis.endpoints:
            step_str = str(ep.step_index) if ep.step_index is not None else "-"
            lines.append(
                f"| {step_str} | `{ep.operation_id}` | `{ep.method}` | `{ep.path}` | "
                f"`{ep.capture_status.value}` | `{ep.action_safety.value}` |"
            )

        if analysis.bindings:
            lines.extend(
                [
                    "",
                    "## Dynamic Token & Session Lineage",
                    "",
                    "| Token | Producer Step | Source | Consumer Step | Target | Preview |",
                    "|-------|---------------|--------|---------------|--------|---------|",
                ]
            )
            for b in analysis.bindings:
                lines.append(
                    f"| `{b.token_name}` | {b.source_step} | `{b.source_locator}` | "
                    f"{b.target_step} | `{b.target_locator}` | `{b.sample_redacted}` |"
                )

        if analysis.warnings or analysis.anti_bot_signals:
            lines.extend(["", "## Diagnostics & Warnings", ""])
            for w in [*analysis.anti_bot_signals, *analysis.warnings]:
                lines.append(f"- {w}")

        return "\n".join(lines) + "\n"

    def render_python_client(
        self, analysis: FlowAnalysis, class_name: str = "GeneratedPortalClient"
    ) -> str:
        """Emit a Python replay client module using `PortalSessionClient`."""
        tx_by_step = {tx.index: tx for tx in analysis.filtered_transactions}
        produced_by_step: dict[int, list[TokenBinding]] = {}
        consumed_by_step: dict[int, list[TokenBinding]] = {}

        for b in analysis.bindings:
            if b.source_type != TokenSourceType.SET_COOKIE:
                produced_by_step.setdefault(b.source_step, []).append(b)
            if b.target_type != TokenTargetType.COOKIE_HEADER:
                consumed_by_step.setdefault(b.target_step, []).append(b)

        lines: list[str] = [
            '"""Auto-generated Python portal client from HAR capture via har2py-replay."""',
            "",
            "from __future__ import annotations",
            "",
            "from typing import Any",
            "",
            "from har2py_replay.runtime import (",
            "    PortalSessionClient,",
            "    PendingCaptureError,",
            "    extract_html_input,",
            "    extract_json_path,",
            "    irreversible_action,",
            ")",
            "",
            "",
            f"class {class_name}(PortalSessionClient):",
            f'    """Replay client for {analysis.base_url}."""',
            "",
            f"    DEFAULT_BASE_URL = {_py_repr(analysis.base_url)}",
            "    ENDPOINT_MANIFEST = {",
        ]
        for ep in analysis.endpoints:
            lines.append(
                f"        {_py_repr(ep.operation_id)}: {{"
                f"'method': {_py_repr(ep.method)}, "
                f"'path': {_py_repr(ep.path)}, "
                f"'status': {_py_repr(ep.capture_status.value)}, "
                f"'safety': {_py_repr(ep.action_safety.value)}"
                f"}},"
            )
        lines.extend(
            [
                "    }",
                "",
                "    def __init__(self, base_url: str | None = None, **kwargs: Any) -> None:",
                "        super().__init__(base_url or self.DEFAULT_BASE_URL, **kwargs)",
                "",
            ]
        )

        for ep in analysis.endpoints:
            lines.extend(self._render_method(ep, tx_by_step, produced_by_step, consumed_by_step))

        return "\n".join(lines)

    def _render_method(
        self,
        ep: EndpointSpec,
        tx_by_step: dict[int, HarTransaction],
        produced_by_step: dict[int, list[TokenBinding]],
        consumed_by_step: dict[int, list[TokenBinding]],
    ) -> list[str]:
        lines: list[str] = []
        is_irreversible = ep.action_safety == ActionSafety.IRREVERSIBLE_MUTATION
        is_pending = ep.capture_status == CaptureStatus.PENDING_CAPTURE

        if is_irreversible:
            lines.append(
                f"    @irreversible_action({_py_repr(ep.operation_id)}, {_py_repr(ep.path)})"
            )

        sig_params = ["self"]
        if ep.step_index is not None:
            tx = tx_by_step[ep.step_index]
            if tx.query_params:
                sig_params.append("query_overrides: dict[str, str] | None = None")
            if tx.form_params or (
                tx.request_text and "json" in (tx.request_mime_type or "").lower()
            ):
                sig_params.append("payload_overrides: dict[str, Any] | None = None")
            if tx.multipart_parts:
                sig_params.append("files: dict[str, tuple[str, bytes, str]] | None = None")
        if is_irreversible:
            sig_params.append("confirm_irreversible: bool = False")

        lines.append(f"    def {ep.operation_id}({', '.join(sig_params)}) -> Any:")
        lines.append(
            f'        """{ep.method} {ep.path} | status={ep.capture_status.value} | safety={ep.action_safety.value}."""'
        )

        if is_pending or ep.step_index is None:
            reason = "; ".join(ep.notes) if ep.notes else "Response shape not verified in HAR"
            lines.append(
                f"        raise PendingCaptureError({_py_repr(ep.operation_id)}, {_py_repr(ep.path)}, {_py_repr(reason)})"
            )
            lines.append("")
            return lines

        tx = tx_by_step[ep.step_index]
        headers_to_send = {}
        for k, v in tx.request_headers.items():
            if k.lower() in {"origin", "referer", "x-requested-with"}:
                headers_to_send[k] = v

        lines.append(f"        headers: dict[str, str] = {_py_repr(headers_to_send)}")

        consumed = consumed_by_step.get(ep.step_index, [])
        for b in consumed:
            tok_key = f"step{b.source_step}_{_sanitize_ident(b.token_name)}"
            if b.target_type == TokenTargetType.REQUEST_HEADER:
                header_name = b.target_locator.split(":", 1)[1]
                existing_val = tx.request_headers.get(header_name, "")
                if existing_val.lower().startswith("bearer "):
                    lines.append(
                        f"        headers[{_py_repr(header_name)}] = f'Bearer {{self.tokens[{_py_repr(tok_key)}]}}'"
                    )
                else:
                    lines.append(
                        f"        headers[{_py_repr(header_name)}] = self.tokens[{_py_repr(tok_key)}]"
                    )

        req_kwargs: list[str] = ["headers=headers", "timeout=self.timeout_seconds"]

        if tx.query_params:
            lines.append(f"        params: dict[str, str] = {_py_repr(tx.query_params)}")
            for b in consumed:
                if b.target_type == TokenTargetType.QUERY_PARAM:
                    q_name = b.target_locator.split(":", 1)[1]
                    tok_key = f"step{b.source_step}_{_sanitize_ident(b.token_name)}"
                    lines.append(
                        f"        params[{_py_repr(q_name)}] = self.tokens[{_py_repr(tok_key)}]"
                    )
            lines.append("        if query_overrides:")
            lines.append("            params.update(query_overrides)")
            req_kwargs.append("params=params")

        if tx.multipart_parts:
            form_fields = {p.name: p.preview for p in tx.multipart_parts if not p.is_file}
            lines.append(f"        form_data: dict[str, Any] = {_py_repr(form_fields)}")
            for b in consumed:
                if b.target_type == TokenTargetType.FORM_FIELD and b.target_locator.startswith(
                    "multipart:"
                ):
                    f_name = b.target_locator.split(":", 1)[1]
                    tok_key = f"step{b.source_step}_{_sanitize_ident(b.token_name)}"
                    lines.append(
                        f"        form_data[{_py_repr(f_name)}] = self.tokens[{_py_repr(tok_key)}]"
                    )
            lines.append("        upload_files = files or {}")
            req_kwargs.append("data=form_data")
            req_kwargs.append("files=upload_files")
        elif tx.form_params:
            lines.append(f"        form_data: dict[str, Any] = {_py_repr(tx.form_params)}")
            for b in consumed:
                if b.target_type == TokenTargetType.FORM_FIELD and b.target_locator.startswith(
                    "form:"
                ):
                    f_name = b.target_locator.split(":", 1)[1]
                    tok_key = f"step{b.source_step}_{_sanitize_ident(b.token_name)}"
                    lines.append(
                        f"        form_data[{_py_repr(f_name)}] = self.tokens[{_py_repr(tok_key)}]"
                    )
            lines.append("        if payload_overrides:")
            lines.append("            form_data.update(payload_overrides)")
            req_kwargs.append("data=form_data")
        elif tx.request_text and "json" in (tx.request_mime_type or "").lower():
            try:
                parsed_body = json.loads(tx.request_text)
            except json.JSONDecodeError:
                parsed_body = {}
            lines.append(f"        json_body: dict[str, Any] = {_py_repr(parsed_body)}")
            for b in consumed:
                if b.target_type == TokenTargetType.JSON_FIELD:
                    j_key = b.target_locator.split(":", 1)[1].split(".")[0]
                    tok_key = f"step{b.source_step}_{_sanitize_ident(b.token_name)}"
                    lines.append(
                        f"        json_body[{_py_repr(j_key)}] = self.tokens[{_py_repr(tok_key)}]"
                    )
            lines.append("        if payload_overrides:")
            lines.append("            json_body.update(payload_overrides)")
            req_kwargs.append("json=json_body")

        lines.append(
            f"        resp = self.session.request({_py_repr(tx.method)}, self.url_for({_py_repr(tx.path)}), {', '.join(req_kwargs)})"
        )
        lines.append("        resp.raise_for_status()")

        # Extract tokens produced by this step for downstream steps
        seen_produced: set[str] = set()
        for b in produced_by_step.get(ep.step_index, []):
            tok_key = f"step{ep.step_index}_{_sanitize_ident(b.token_name)}"
            if tok_key in seen_produced:
                continue
            seen_produced.add(tok_key)
            if b.source_type == TokenSourceType.HTML_INPUT:
                field_name = b.token_name
                lines.append(
                    f"        self.tokens[{_py_repr(tok_key)}] = extract_html_input(resp.text, {_py_repr(field_name)})"
                )
            elif b.source_type == TokenSourceType.JSON_FIELD:
                lines.append(
                    f"        self.tokens[{_py_repr(tok_key)}] = str(extract_json_path(resp.json(), {_py_repr(b.token_name)}))"
                )
            elif b.source_type == TokenSourceType.RESPONSE_HEADER:
                lines.append(
                    f"        self.tokens[{_py_repr(tok_key)}] = resp.headers[{_py_repr(b.token_name)}]"
                )

        lines.append("        return resp")
        lines.append("")
        return lines

    def write_bundle(self, analysis: FlowAnalysis, output_dir: str | Path) -> dict[str, Path]:
        """Write generated Python client, Mermaid report, and JSON analysis manifest to disk."""
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        client_path = out / "generated_client.py"
        report_path = out / "sequence_report.md"
        manifest_path = out / "flow_manifest.json"

        client_path.write_text(self.render_python_client(analysis), encoding="utf-8")
        report_path.write_text(self.render_mermaid_report(analysis), encoding="utf-8")
        manifest_path.write_text(
            analysis.model_dump_json(indent=2, exclude={"filtered_transactions"}),
            encoding="utf-8",
        )
        return {
            "client": client_path,
            "report": report_path,
            "manifest": manifest_path,
        }
