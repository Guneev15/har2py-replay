"""CLI entrypoint for `har2py`."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from har2py_replay.analyzer import FlowAnalyzer
from har2py_replay.codegen import ClientGenerator
from har2py_replay.parser import parse_har_file


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="har2py",
        description="Reverse-engineer HAR 1.2 captures into dependency graphs and honest Python clients.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = sub.add_parser("analyze", help="Inspect a HAR file and print flow diagnostics.")
    analyze_cmd.add_argument("har_path", type=Path, help="Path to .har capture file")
    analyze_cmd.add_argument("--json", action="store_true", help="Emit JSON summary")

    gen_cmd = sub.add_parser(
        "generate", help="Generate Python replay client and Mermaid sequence report."
    )
    gen_cmd.add_argument("har_path", type=Path, help="Path to .har capture file")
    gen_cmd.add_argument(
        "-o", "--out", type=Path, default=Path("generated_replay"), help="Output directory"
    )
    gen_cmd.add_argument(
        "--pending-manifest",
        type=Path,
        default=None,
        help="Optional JSON file listing unverified endpoints to mark pending_capture (501).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    transactions, total_raw = parse_har_file(args.har_path)
    extra_pending = None
    if getattr(args, "pending_manifest", None):
        extra_pending = json.loads(args.pending_manifest.read_text(encoding="utf-8"))

    analysis = FlowAnalyzer().analyze(
        transactions,
        total_raw_entries=total_raw,
        extra_pending_endpoints=extra_pending,
    )

    if args.command == "analyze":
        if args.json:
            print(analysis.model_dump_json(indent=2, exclude={"filtered_transactions"}))
        else:
            print(f"Base URL: {analysis.base_url}")
            print(
                f"Transactions: {len(analysis.filtered_transactions)} (of {analysis.total_raw_entries} raw)"
            )
            print(f"Token bindings discovered: {len(analysis.bindings)}")
            for b in analysis.bindings:
                print(
                    f"  - step {b.source_step} ({b.source_locator}) -> "
                    f"step {b.target_step} ({b.target_locator}) [{b.sample_redacted}]"
                )
            for ep in analysis.endpoints:
                print(
                    f"  * [{ep.capture_status.value}] {ep.method} {ep.path} "
                    f"({ep.action_safety.value})"
                )
        return 0

    if args.command == "generate":
        paths = ClientGenerator().write_bundle(analysis, args.out)
        for label, path in paths.items():
            print(f"Wrote {label}: {path}")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
