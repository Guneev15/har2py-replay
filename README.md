# har2py-replay

Reverse-engineer Chrome DevTools `.har` (HTTP Archive 1.2) captures into **session/token dependency graphs**, **Mermaid API sequence reports**, and **honest Python replay clients**.

Designed specifically for multi-step, login-gated web portals (CSRF tokens, cookie chains, CAPTCHA challenges, OTP exchanges, `Origin`/`Referer` checks, multipart uploads, and irreversible e-filing actions).

## Key Engineering Guarantees

1. **Automated Dynamic Token Lineage**:
   - Correlates `Set-Cookie` → `Cookie`, HTML `<input type="hidden">` / `<meta name="csrf*">` → form/header fields, and JSON response fields (`otp_challenge_id`, `bearer_token`, `draft_id`) → downstream `Authorization: Bearer` / JSON / query parameters.
2. **Honesty in Code (`verified` vs. `pending_capture`)**:
   - Endpoints without a confirmed `2xx` response shape in the HAR (or declared in `--pending-manifest`) are emitted as `pending_capture` and **strictly raise `PendingCaptureError` (HTTP `501`)** instead of guessing or returning fabricated stub payloads.
3. **Irreversible Action Safety Guards**:
   - Distinguishes `public_read`, `authenticated_read`, and `irreversible_mutation`. Mutating endpoints (uploads, appeal submissions) are wrapped with `@irreversible_action` and refuse execution unless `confirm_irreversible=True` is passed explicitly.
4. **Secret-Redacting Logging**:
   - `SecretRedactingFilter` scrubs `Cookie`, `Set-Cookie`, `Authorization: Bearer ...`, CSRF tokens, passwords, and OTPs before log emission.

## Quickstart

```bash
pip install -e ".[dev]"

# Inspect token bindings and endpoint safety classifications
har2py analyze path/to/portal_capture.har

# Generate replay client + Mermaid sequence diagram + JSON flow manifest
har2py generate path/to/portal_capture.har -o ./generated_portal --pending-manifest pending.json
```

## Architecture

- [`src/har2py_replay/parser.py`](src/har2py_replay/parser.py) — HAR 1.2 parser, static asset noise filter, cookie/multipart body decoder.
- [`src/har2py_replay/analyzer.py`](src/har2py_replay/analyzer.py) — Token producer/consumer lineage graph, `Origin`/`Referer`/WAF signal detector, and endpoint safety/verification classifier.
- [`src/har2py_replay/codegen.py`](src/har2py_replay/codegen.py) — Emits `generated_client.py`, `sequence_report.md` (with Mermaid `sequenceDiagram`), and `flow_manifest.json`.
- [`src/har2py_replay/runtime.py`](src/har2py_replay/runtime.py) — `PortalSessionClient`, `PendingCaptureError` (501), `IrreversibleActionError`, `@irreversible_action`, and `SecretRedactingFilter`.
- [`tests/target_portal.py`](tests/target_portal.py) — Realistic FastAPI login-gated portal test target (CSRF, CAPTCHA, OTP, Bearer, multipart PDF upload, appeal submission) used for true offline end-to-end replay verification.

## Running Tests

```bash
pytest -v
ruff check src tests
```
