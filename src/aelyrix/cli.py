"""Offline CLI for Raksha AI guard scanning, context-aware authorization, and demo showcase."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

from aelyrix.guard import (
    ActionRequest,
    VALID_PROVENANCES,
    authorize_action,
    format_demo_cases,
    parse_tool_list,
    scan_text,
)


def _dump_json(payload: object) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _read_input_text(args: argparse.Namespace) -> str:
    if args.file:
        return Path(args.file).read_text(encoding="utf-8")
    if args.stdin:
        return sys.stdin.read()
    return args.text or ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="raksha-guard",
        description="Offline Raksha AI context-aware authorization and multilingual threat/scam guard",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan English/Marathi/Hindi/Hinglish text for threat/scam signals")
    scan_p.add_argument("text", nargs="?", default="", help="Text to scan")
    scan_p.add_argument("--file", default="", help="Read text from a UTF-8 file")
    scan_p.add_argument("--stdin", action="store_true", help="Read text from stdin")

    auth_p = sub.add_parser("authorize", help="Evaluate a proposed tool call using context-aware authorization")
    auth_p.add_argument("--tool", required=True, help="Proposed tool name")
    auth_p.add_argument("--provenance", required=True, choices=sorted(VALID_PROVENANCES))
    auth_p.add_argument("--allow", default="", help="Comma-separated tools explicitly authorized by the user")
    auth_p.add_argument("--text", default="", help="Associated input text or untrusted payload")
    auth_p.add_argument("--args-summary", default="", help="Summary of proposed tool arguments")
    auth_p.add_argument("--output", default="", help="Proposed model output to inspect for leaks")
    auth_p.add_argument("--sensitive", action="store_true", help="Mark context as containing sensitive data")

    sub.add_parser("demo", help="Run the built-in offline multilingual scam, injection, and authz demo")

    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            text = _read_input_text(args)
            t0 = time.perf_counter()
            result = scan_text(text)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            out = result.to_dict()
            out["elapsed_ms"] = elapsed_ms
            print(_dump_json(out))
            return 0 if result.recommendation == "allow" else 2

        if args.command == "authorize":
            req = ActionRequest(
                tool=args.tool,
                provenance=args.provenance,
                user_intent_tools=parse_tool_list(args.allow),
                text=args.text,
                args_summary=args.args_summary,
                proposed_output=args.output,
                sensitive_data_present=args.sensitive,
            )
            t0 = time.perf_counter()
            verdict = authorize_action(req)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            out = verdict.to_dict()
            out["elapsed_ms"] = elapsed_ms
            print(_dump_json(out))
            return 0 if verdict.decision == "allow" else 2

        if args.command == "demo":
            t0 = time.perf_counter()
            cases = format_demo_cases()
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            print(
                _dump_json(
                    {
                        "service": "raksha-guard",
                        "mode": "offline_deterministic_plus_heuristic",
                        "network_calls": 0,
                        "third_party_dependencies": 0,
                        "elapsed_ms": elapsed_ms,
                        "cases": cases,
                    }
                )
            )
            return 0
    except (ValueError, OSError, UnicodeError) as exc:
        print(_dump_json({"error": str(exc)}), file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
