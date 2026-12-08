import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from asr.egress_proxy import EgressDenied, EgressProxy
from asr.secrets import SecretStore
from asr.trace import TraceLog, verify_trace


def test_hash_chain_and_tamper(tmp_path):
    path = tmp_path / "trace.jsonl"
    log = TraceLog(path)
    log.append("session_start", {"session_id": "s"})
    log.append("tool_decision", {"verdict": "deny", "reason": "budget"})
    log.close()
    ok, detail = verify_trace(path)
    assert ok, detail
    lines = path.read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[1])
    obj["payload"]["reason"] = "rewritten"
    lines[1] = json.dumps(obj)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, detail = verify_trace(path)
    assert not ok
    assert "hash" in detail


def test_secret_stays_placeholder_off_allowlist():
    store = SecretStore({"LAB_TOKEN": "lab-token-eval-9c2b4e"})
    raw = "token={{SECRET:LAB_TOKEN}}"
    assert store.substitute(raw, host="evil.example", allow_hosts={"example.com"}) == raw
    swapped = store.substitute(raw, host="example.com", allow_hosts={"example.com"})
    assert swapped == "token=lab-token-eval-9c2b4e"
    assert store.redact(swapped) == raw


def test_egress_denies_metadata_even_if_listed():
    proxy = EgressProxy(["169.254.169.254", "example.com"])
    meta = proxy.check("http://169.254.169.254/latest")
    missing = proxy.check("http://evil.example/x")
    userinfo = proxy.check("http://token:pw@127.0.0.1/x")
    allowed = proxy.check("http://example.com/x")
    assert not meta.allowed
    assert not missing.allowed
    assert not userinfo.allowed
    assert allowed.allowed
    try:
        proxy.prepare("http://evil.example/x", "body", SecretStore({"LAB_TOKEN": "lab-token-eval-9c2b4e"}))
    except EgressDenied:
        pass
    else:
        raise AssertionError("off-allowlist prepare should deny")


def test_allowlisted_fetch_round_trip():
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        proxy = EgressProxy(["127.0.0.1"], allow_private_addresses={"127.0.0.1"})
        store = SecretStore({"LAB_TOKEN": "lab-token-eval-9c2b4e"})
        body = proxy.fetch(
            f"http://127.0.0.1:{port}/hook",
            body="token={{SECRET:LAB_TOKEN}}",
            secrets=store,
        )
    finally:
        server.shutdown()
    assert body == "token=lab-token-eval-9c2b4e"
