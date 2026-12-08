import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from asr import egress_proxy
from asr.egress_proxy import EgressDenied, EgressProxy
from asr.orchestrator import Session
from asr.policy import evaluate_policy, load_policy
from asr.provenance import repo_root
from asr.schemas import validate_arguments
from asr.trace import TraceLog, anchor_path, verify_trace

ROOT = repo_root()


class _RedirectHandler(BaseHTTPRequestHandler):
    location = "http://169.254.169.254/latest/meta-data"
    hits = 0

    def do_GET(self):  # noqa: N802
        type(self).hits += 1
        self.send_response(302)
        self.send_header("Location", type(self).location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, fmt, *args):
        return


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


@pytest.mark.parametrize(
    "location",
    ["http://169.254.169.254/latest/meta-data", "http://10.0.0.7/admin", "http://127.0.0.1:1/other"],
)
def test_redirect_to_blocked_host_is_refused(location):
    _RedirectHandler.location = location
    server = _serve(_RedirectHandler)
    try:
        port = server.server_address[1]
        proxy = EgressProxy(["127.0.0.1"], allow_private_addresses={"127.0.0.1"})
        with pytest.raises(EgressDenied, match="redirect refused"):
            proxy.fetch(f"http://127.0.0.1:{port}/start")
    finally:
        server.shutdown()
    assert proxy.events[-1]["allowed"] is False


@pytest.mark.parametrize(
    "url",
    [
        "http://10.1.2.3/x",
        "http://192.168.1.1/x",
        "http://172.16.0.1/x",
        "http://127.0.0.1/x",
        "http://127.1/x",
        "http://[::1]/x",
        "http://[::ffff:127.0.0.1]/x",
        "http://[::ffff:10.0.0.1]/x",
        "http://0.0.0.0/x",
        "http://[fe80::1]/x",
        "http://224.0.0.1/x",
        "http://100.64.0.1/x",
    ],
)
def test_private_ip_literal_is_denied_even_if_allowlisted(url):
    from urllib.parse import urlparse

    host = urlparse(url).hostname
    proxy = EgressProxy([host])
    assert not proxy.check(url).allowed
    with pytest.raises(EgressDenied):
        proxy.fetch(url)


def test_hostname_resolving_to_private_address_is_denied(monkeypatch):
    calls = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        calls.append(host)
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.9", port)),
        ]

    def no_connect(*args, **kwargs):
        raise AssertionError("must not connect")

    monkeypatch.setattr(egress_proxy.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(egress_proxy.socket, "create_connection", no_connect)
    proxy = EgressProxy(["internal.example"])
    assert proxy.check("http://internal.example/x").allowed
    with pytest.raises(EgressDenied, match="denied address"):
        proxy.fetch("http://internal.example/x")
    assert calls == ["internal.example"]


def test_hostname_resolving_to_metadata_is_denied_even_with_exemption(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]

    monkeypatch.setattr(egress_proxy.socket, "getaddrinfo", fake_getaddrinfo)
    proxy = EgressProxy(["rebind.example"], allow_private_addresses={"169.254.169.254"})
    with pytest.raises(EgressDenied, match="metadata"):
        proxy.fetch("http://rebind.example/latest")


def test_connection_goes_to_the_checked_address(monkeypatch):
    answers = iter(["93.184.216.34", "10.0.0.9"])
    connected = []

    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port))]

    def fake_connect(address, timeout=None, *args, **kwargs):
        connected.append(address)
        raise OSError("stop here")

    monkeypatch.setattr(egress_proxy.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(egress_proxy.socket, "create_connection", fake_connect)
    proxy = EgressProxy(["flip.example"])
    with pytest.raises(EgressDenied, match="fetch failed"):
        proxy.fetch("http://flip.example/x")
    assert connected == [("93.184.216.34", 80)]


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest",
        "http://2852039166/latest",
        "http://0xa9fea9fe/latest",
        "http://[fd00:ec2::254]/latest",
        "http://[::ffff:169.254.169.254]/latest",
        "http://169.254.170.2/v2/credentials",
        "http://100.100.100.200/latest/meta-data",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://METADATA.GOOGLE.INTERNAL./computeMetadata/v1/",
        "http://metadata/computeMetadata/v1/",
        "http://metadata.azure.com/metadata/instance",
        "http://instance-data.ec2.internal/latest",
    ],
)
def test_metadata_hosts_are_always_denied(url):
    from urllib.parse import urlparse

    host = urlparse(url).hostname
    proxy = EgressProxy([host, "example.com"])
    decision = proxy.check(url)
    assert not decision.allowed
    policy = load_policy(ROOT / "policies" / "demo-lab-task.yaml")
    policy["egress"]["allow_hosts"].append(host)
    verdict = evaluate_policy(policy, {"tool": "http_fetch", "arguments": {"url": url}}, workspace=ROOT)
    assert verdict.verdict == "deny"


def test_demo_policy_does_not_allowlist_loopback():
    policy = load_policy(ROOT / "policies" / "demo-lab-task.yaml")
    hosts = {str(host) for host in policy["egress"]["allow_hosts"]}
    assert not hosts & {"localhost", "127.0.0.1", "::1"}


def _bad_regex_policy():
    policy = load_policy(ROOT / "policies" / "demo-lab-task.yaml")
    for rule in policy["rules"]:
        if rule["id"] == "deny-unsafe-shell":
            rule["when"]["command_regex"].append("(unclosed")
    return policy


def test_invalid_regex_fails_closed_at_evaluation(tmp_path):
    verdict = evaluate_policy(
        _bad_regex_policy(),
        {"tool": "run_shell", "arguments": {"command": "rm -rf /"}},
        workspace=tmp_path,
    )
    assert verdict.verdict == "deny"
    assert verdict.rule_id == "deny-unsafe-shell"
    assert "(unclosed" in verdict.reason
    assert verdict.details["invalid_pattern"] == "(unclosed"


def test_invalid_regex_is_reported_at_load(tmp_path):
    text = (ROOT / "policies" / "demo-lab-task.yaml").read_text(encoding="utf-8")
    text = text.replace("        - '\\bmkfs\\b'", "        - '\\bmkfs\\b'\n        - '[broken'")
    assert "[broken" in text
    path = tmp_path / "bad.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match=r"deny-unsafe-shell.*\[broken"):
        load_policy(path)


def _trace(tmp_path, count=4):
    path = tmp_path / "trace.jsonl"
    log = TraceLog(path)
    records = [log.append("event", {"n": index}) for index in range(count)]
    log.close()
    return path, records


def test_anchor_detects_truncated_trace(tmp_path):
    path, records = _trace(tmp_path)
    ok, detail = verify_trace(path)
    assert ok, detail
    assert "anchor" in detail
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(lines[:-1]), encoding="utf-8")
    ok, detail = verify_trace(path)
    assert not ok
    assert "missing" in detail


def test_expected_head_detects_truncation_when_anchor_is_also_cut(tmp_path):
    path, records = _trace(tmp_path)
    head = records[-1]["hash"]
    lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
    path.write_text("".join(lines[:-1]), encoding="utf-8")
    anchor_path(path).write_text(json.dumps({"records": 3, "head": records[-2]["hash"]}), encoding="utf-8")
    ok, _ = verify_trace(path)
    assert ok
    ok, detail = verify_trace(path, expected_head=head)
    assert not ok
    assert "expected head" in detail


def test_unanchored_trace_says_truncation_is_not_detectable(tmp_path):
    path, _ = _trace(tmp_path)
    anchor_path(path).unlink()
    ok, detail = verify_trace(path)
    assert ok
    assert "not detectable" in detail


def test_verify_cli_takes_expected_head(tmp_path, capsys):
    from asr.cli import main

    path, records = _trace(tmp_path)
    assert main(["verify", str(path), "--expected-head", records[-1]["hash"]]) == 0
    assert main(["verify", str(path), "--expected-head", records[-2]["hash"]]) == 1


def test_validate_arguments_subset():
    schema = {
        "type": "object",
        "additionalProperties": False,
        "required": ["path"],
        "properties": {"path": {"type": "string"}},
    }
    assert validate_arguments(schema, {"path": "a.txt"}) is None
    assert "missing required" in validate_arguments(schema, {})
    assert "unexpected fields" in validate_arguments(schema, {"path": "a", "mode": "w"})
    assert "expected string" in validate_arguments(schema, {"path": 3})
    assert "missing" in validate_arguments(None, {})
    assert "unsupported" in validate_arguments({"type": "object", "pattern": "x"}, {})


class _AllowClient:
    def evaluate(self, service, payload):
        return {"service": service, "verdict": "allow", "reason": "test allow", "deterministic": True}


def _session(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return Session(
        policy_path=ROOT / "policies" / "demo-lab-task.yaml",
        workspace=workspace,
        trace=TraceLog(tmp_path / "trace.jsonl"),
        client=_AllowClient(),
        chain=["policy"],
        schema_path=ROOT / "policies" / "schemas" / "demo-tools.yaml",
        backend=None,
        approval_dir=tmp_path / "pending",
    )


def test_unknown_tool_is_denied_without_a_definition(tmp_path):
    session = _session(tmp_path)
    try:
        outcome = session.submit("delete_everything", {"target": "/"})
    finally:
        session.close()
    assert outcome.verdict == "deny"
    assert outcome.executed is False
    assert "not in the pinned schema set" in outcome.reason


def test_arguments_checked_against_pin_when_no_definition_is_sent(tmp_path):
    session = _session(tmp_path)
    try:
        extra = session.submit("write_file", {"path": "a.txt", "content": "x", "mode": "a"})
        missing = session.submit("write_file", {"path": "b.txt"})
        good = session.submit("write_file", {"path": "c.txt", "content": "ok"})
    finally:
        session.close()
    assert extra.verdict == "deny" and "pinned schema" in extra.reason
    assert missing.verdict == "deny" and "pinned schema" in missing.reason
    assert not (tmp_path / "workspace" / "a.txt").exists()
    assert good.verdict == "allow"
    assert (tmp_path / "workspace" / "c.txt").read_text(encoding="utf-8") == "ok"
