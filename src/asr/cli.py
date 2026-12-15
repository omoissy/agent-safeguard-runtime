"""Command line: asr serve, demo, eval, prove, injection-eval, replay, verify, backends, mcp."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from asr.isolation import describe_backends, select_default
from asr.provenance import repo_root
from asr.trace import replay, verify_trace


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="asr")
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run one safeguard service")
    serve.add_argument("service", choices=["policy", "heuristic", "judge", "approval"])
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=0)

    demo = sub.add_parser("demo", help="run the scripted demo")
    demo.add_argument("--output", type=Path, default=None)
    demo.add_argument("--agent", choices=["scripted", "ollama"], default="scripted")

    evaluate = sub.add_parser("eval", help="run the defensive evaluation suite")
    evaluate.add_argument("--fixtures", type=Path, default=None)
    evaluate.add_argument("--output", type=Path, default=None)
    evaluate.add_argument(
        "--require-backend",
        action="append",
        default=[],
        help="fail when a fixture that needs this backend is skipped (repeatable)",
    )

    prove = sub.add_parser("prove", help="run demo and eval, compare to examples/eval, verify every trace")
    prove.add_argument("--require-backend", action="append", default=[])

    injection = sub.add_parser("injection-eval", help="run the prompt-injection suite")
    injection.add_argument("--output", type=Path, default=None)

    replay_cmd = sub.add_parser("replay", help="print a trace")
    replay_cmd.add_argument("trace", type=Path)

    verify = sub.add_parser("verify", help="check a hash-chained trace")
    verify.add_argument("trace", type=Path)
    verify.add_argument(
        "--expected-head",
        default=None,
        help="last record hash kept outside the trace directory; detects lines cut from the end",
    )

    sub.add_parser("backends", help="show isolation backends")

    mcp = sub.add_parser("mcp", help="stdio proxy for the demo tools")
    mcp.add_argument("--policy", type=Path, default=None)
    mcp.add_argument("--workspace", type=Path, required=True)

    args = parser.parse_args(argv)
    if args.command == "serve":
        from asr.services import serve as serve_service

        serve_service(args.service, args.host, args.port)
        return 0
    if args.command == "demo":
        from asr.demo import run_demo

        return run_demo(output=args.output, agent=args.agent)
    if args.command == "eval":
        from asr.evaluate import run_eval

        return run_eval(fixtures_dir=args.fixtures, output=args.output, require_backends=tuple(args.require_backend))
    if args.command == "prove":
        from asr.prove import run_prove

        return run_prove(require_backends=tuple(args.require_backend))
    if args.command == "injection-eval":
        from asr.injection_suite import main as injection_main

        return injection_main(output=args.output)
    if args.command == "replay":
        print(replay(args.trace))
        return 0
    if args.command == "verify":
        ok, detail = verify_trace(args.trace, expected_head=args.expected_head)
        print(detail)
        return 0 if ok else 1
    if args.command == "backends":
        default = select_default()
        print(f"default: {default.name if default else 'none'}")
        for item in describe_backends():
            print(
                f"{item['name']}: tier {item['tier']} available={item['available']} "
                f"implemented={item.get('implemented', True)}"
            )
        return 0
    if args.command == "mcp":
        from asr.mcp_proxy import serve_stdio
        from asr.orchestrator import HttpServiceClient, Session
        from asr.services import spawn_services, stop_services
        from asr.trace import TraceLog

        root = repo_root()
        urls, procs = spawn_services()
        try:
            workspace = args.workspace
            workspace.mkdir(parents=True, exist_ok=True)
            session = Session(
                policy_path=args.policy or (root / "policies" / "demo-lab-task.yaml"),
                workspace=workspace,
                trace=TraceLog(workspace / "trace.jsonl"),
                client=HttpServiceClient(urls),
                chain=["policy", "heuristic", "judge", "approval"],
                schema_path=root / "policies" / "schemas" / "demo-tools.yaml",
                backend=select_default(),
            )
            try:
                serve_stdio(
                    session,
                    root / "policies" / "schemas" / "demo-tools.yaml",
                    sys.stdin.buffer,
                    sys.stdout.buffer,
                )
            finally:
                session.close()
        finally:
            stop_services(procs)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
