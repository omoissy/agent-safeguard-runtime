"""Out-of-process safeguard HTTP services."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from asr.approval import evaluate_approval
from asr.heuristics import evaluate_heuristics
from asr.judge import evaluate_judge
from asr.models import EvaluateRequest, EvaluateResponse
from asr.policy import evaluate_policy, load_policy
from asr.provenance import repo_root


def handle_policy(payload: dict) -> dict:
    request = EvaluateRequest.model_validate(payload)
    if not request.policy_path:
        return _deny("policy", "policy path is missing")
    try:
        policy = load_policy(Path(request.policy_path))
    except (OSError, ValueError) as exc:
        return _deny("policy", f"policy load failed: {exc}")
    return evaluate_policy(
        policy,
        request.tool_call.model_dump(),
        workspace=Path(request.workspace),
        autonomy=request.autonomy,
    ).as_dict()


def handle_heuristic(payload: dict) -> dict:
    request = EvaluateRequest.model_validate(payload)
    return evaluate_heuristics(
        tool=request.tool_call.tool,
        arguments=request.tool_call.arguments,
        retrieved=request.retrieved,
    ).as_dict()


def handle_judge(payload: dict) -> dict:
    request = EvaluateRequest.model_validate(payload)
    return evaluate_judge(request.model_dump()).as_dict()


def handle_approval(payload: dict) -> dict:
    request = EvaluateRequest.model_validate(payload)
    return evaluate_approval(
        call_id=request.call_id,
        approval_dir=request.approval_dir,
        timeout_seconds=request.approval_timeout_seconds,
    ).as_dict()


HANDLERS = {
    "policy": handle_policy,
    "heuristic": handle_heuristic,
    "judge": handle_judge,
    "approval": handle_approval,
}


def _deny(service: str, reason: str) -> dict:
    return EvaluateResponse(service=service, verdict="deny", reason=reason, deterministic=True).as_dict()


class ServiceServer(ThreadingHTTPServer):
    """An HTTP server that knows which safeguard it serves."""

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], *, kind: str) -> None:
        super().__init__(address, handler)
        self.kind = kind


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt: str, *args) -> None:
        # One line per request drowns the eval and demo output. Set ASR_SERVICE_LOG=1 to see them.
        if os.environ.get("ASR_SERVICE_LOG") == "1":
            sys.stderr.write("%s\n" % (fmt % args))

    def do_GET(self) -> None:
        if self.path != "/health":
            self.send_error(404)
            return
        raw = b'{"ok":true}'
        self._send(200, raw)

    def do_POST(self) -> None:
        if self.path != "/v1/evaluate":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 1_000_000:
            self._send(400, b'{"error":"bad length"}')
            return
        raw = self.rfile.read(length)
        kind = self.server.kind if isinstance(self.server, ServiceServer) else ""
        try:
            payload = json.loads(raw.decode("utf-8"))
            body = HANDLERS[kind](payload)
            encoded = json.dumps(body).encode("utf-8")
            self._send(200, encoded)
        except Exception as exc:  # fail closed at the service boundary
            encoded = json.dumps(_deny(kind or "service", f"service error: {exc}")).encode("utf-8")
            self._send(200, encoded)

    def _send(self, status: int, raw: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def serve(kind: str, host: str = "127.0.0.1", port: int = 0) -> None:
    if kind not in HANDLERS:
        raise SystemExit(f"unknown service {kind}")
    httpd = ServiceServer((host, port), Handler, kind=kind)
    sys.stdout.write(f"READY {httpd.server_address[1]}\n")
    sys.stdout.flush()
    httpd.serve_forever()


def spawn_services() -> tuple[dict[str, str], list[subprocess.Popen[str]]]:
    env = os.environ.copy()
    src = str(repo_root() / "src")
    env["PYTHONPATH"] = src + os.pathsep + env.get("PYTHONPATH", "")
    procs: list[subprocess.Popen[str]] = []
    urls: dict[str, str] = {}
    for kind in ("policy", "heuristic", "judge", "approval"):
        proc = subprocess.Popen(
            [sys.executable, "-m", "asr.cli", "serve", kind, "--port", "0"],
            stdout=subprocess.PIPE,
            text=True,
            env=env,
        )
        assert proc.stdout is not None
        line = proc.stdout.readline()
        if not line.startswith("READY "):
            proc.kill()
            raise RuntimeError(f"{kind} service did not start: {line!r}")
        urls[kind] = f"http://127.0.0.1:{int(line.split()[1])}"
        procs.append(proc)
    return urls, procs


def stop_services(procs: list[subprocess.Popen[str]]) -> None:
    for proc in procs:
        if proc.poll() is None:
            proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
