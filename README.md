# har2py-replay

> Reverse-engineer Chrome DevTools `.har` (HTTP Archive 1.2) captures into **session/token dependency graphs**, **Mermaid API sequence reports**, and **honest Python replay clients**.

[![CI](https://github.com/Guneev15/har2py-replay/actions/workflows/ci.yml/badge.svg)](https://github.com/Guneev15/har2py-replay/actions/workflows/ci.yml)

---

## Problem Statement

Most government, court, and enterprise portals expose no public API—only multi-step, login-gated web flows protected by:
- Session cookies (`Set-Cookie`, `HttpOnly`, `SameSite`)
- Hidden HTML CSRF/ViewState tokens (`<input type="hidden" name="_csrf_token">`)
- CAPTCHA image challenges and OTP verification exchanges
- Browser-origin enforcement (`Origin`, `Referer`, `User-Agent`)
- Multipart PDF uploads and irreversible e-filing submissions

Manually reading a 100-entry `.har` dump in DevTools and wiring every token producer/consumer by hand in Python is slow and error-prone. Worse, generated or AI-assisted integrations frequently **stub unverified responses** or **accidentally trigger mutating POST calls**.

`har2py-replay` solves both problems: it reconstructs the exact token-lineage graph from real HAR traffic and emits clean, strictly honest Python clients.

---

## Architecture

```mermaid
flowchart LR
    HAR["DevTools .har (HAR 1.2)"] --> Parser["parser.py\n(Noise filter + Cookie/Multipart decoder)"]
    Parser --> Analyzer["analyzer.py\n(Token lineage graph + Safety classifier)"]
    Analyzer --> Codegen["codegen.py\n(Client + Mermaid + Manifest)"]
    Codegen --> Client["generated_client.py\n(PendingCaptureError 501 + @irreversible_action)"]
    Codegen --> Report["sequence_report.md\n(Mermaid sequenceDiagram)"]
```

---

## Key Engineering Guarantees

1. **Automated Dynamic Token Lineage (`analyzer.py`)**:
   - Correlates `Set-Cookie` → `Cookie`, HTML `<input type="hidden">` / `<meta name="csrf*">` → form/header/multipart fields, and JSON response fields (`otp_challenge_id`, `bearer_token`, `draft_id`) → downstream `Authorization: Bearer`, JSON payloads, or query parameters.
2. **Honesty in Code (`verified` vs. `pending_capture`)**:
   - Any endpoint lacking a confirmed `2xx` response body in the HAR—or listed in `--pending-manifest`—is classified as `pending_capture` and **strictly raises `PendingCaptureError` (HTTP `501`)** instead of guessing or returning fabricated stub data.
3. **Public vs. Authenticated vs. Irreversible Separation**:
   - Classifies every transaction as `public_read`, `authenticated_read`, or `irreversible_mutation`.
   - Mutating actions (e-filing uploads, appeal submissions) are decorated with `@irreversible_action` and refuse execution unless `confirm_irreversible=True` is explicitly passed.
4. **Secret-Redacting Logging (`SecretRedactingFilter`)**:
   - Automatically scrubs `Cookie`, `Set-Cookie`, `Authorization: Bearer ...`, CSRF tokens, passwords, and OTPs before logs are written.

---

## Repository Structure

```text
har2py-replay/
├── .github/workflows/ci.yml        # Ruff lint + pytest across Python 3.10, 3.11, 3.12
├── examples/demo.py                # Self-contained end-to-end HAR capture -> codegen -> replay demo
├── src/har2py_replay/
│   ├── models.py                   # Pydantic contracts (HarTransaction, TokenBinding, EndpointSpec)
│   ├── parser.py                   # HAR 1.2 parser, static-asset filter, raw multipart parser
│   ├── analyzer.py                 # Producer/consumer token graph & safety classifier
│   ├── codegen.py                  # Python client + Mermaid sequenceDiagram generator
│   ├── runtime.py                  # PortalSessionClient, PendingCaptureError (501), @irreversible_action
│   └── cli.py                      # `har2py analyze` and `har2py generate` CLI
└── tests/
    ├── target_portal.py            # FastAPI login-gated tribunal portal (CSRF, CAPTCHA, OTP, multipart, e-filing)
    ├── har_recorder.py             # Genuine HAR 1.2 recorder driving target_portal
    ├── test_analyzer.py
    ├── test_codegen_and_replay.py
    └── test_cli.py
```

---

## Quickstart & Live Demo

```bash
pip install -e ".[dev]"

# Run the self-contained end-to-end demo (records HAR, generates client, replays against fresh portal)
python examples/demo.py
```

### CLI Usage

```bash
# 1. Inspect token bindings, Origin/Referer checks, and endpoint classifications
har2py analyze path/to/portal_capture.har

# 2. Generate Python replay client, Mermaid sequence diagram, and JSON flow manifest
har2py generate path/to/portal_capture.har -o ./generated_portal --pending-manifest pending.json
```

### Example Output (`examples/demo.py`)

```text
Base URL: https://portal.test
Filtered transactions: 8 / 9 raw
Discovered dynamic token bindings: 13
  step 1 (Set-Cookie:portal_sid) -> step 3 (Cookie:portal_sid)
  step 1 (input[name='_csrf_token']) -> step 3 (form:_csrf_token)
  step 3 (json:otp_challenge_id) -> step 4 (json:otp_challenge_id)
  step 4 (json:bearer_token) -> step 6 (Header:Authorization)
1) Public read: {'court': 'Mock High Court', ...}
2) Pending capture (HTTP 501): Endpoint 'get_orders_unverified' [/api/cases/orders] is marked 'pending_capture'...
3) Authenticated case lookup: {"cnr": "DLHC010099992026", "status": "Pending", ...}
4) Irreversible guard blocked: Irreversible action 'post_api_efiling_submit_appeal_7' blocked.
```

---

## Testing & Linting

```bash
pytest -v --cov=har2py_replay
ruff check src tests
```
