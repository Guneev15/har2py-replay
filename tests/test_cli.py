"""CLI integration tests for `har2py`."""

from __future__ import annotations

import json
from pathlib import Path

from har2py_replay.cli import main
from tests.har_recorder import record_portal_har


def test_cli_analyze_and_generate(tmp_path: Path, capsys: object) -> None:
    har_path = tmp_path / "capture.har"
    har_path.write_text(json.dumps(record_portal_har()), encoding="utf-8")

    pending_path = tmp_path / "pending.json"
    pending_path.write_text(
        json.dumps([{"operation_id": "get_orders", "method": "GET", "path": "/api/orders"}]),
        encoding="utf-8",
    )

    rc_analyze = main(["analyze", str(har_path), "--json"])
    assert rc_analyze == 0

    out_dir = tmp_path / "out"
    rc_gen = main(
        ["generate", str(har_path), "-o", str(out_dir), "--pending-manifest", str(pending_path)]
    )
    assert rc_gen == 0
    assert (out_dir / "generated_client.py").exists()
    assert (out_dir / "sequence_report.md").exists()
    assert (out_dir / "flow_manifest.json").exists()
