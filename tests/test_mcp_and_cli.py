import json

from asr.mcp_proxy import handle_message, mcp_tool, read_message, write_message
from asr.orchestrator import HttpServiceClient, Session
from asr.provenance import repo_root
from asr.schemas import load_tool_schemas
from asr.trace import TraceLog, replay, verify_trace


def test_verify_cli_detects_a_good_trace(tmp_path):
    path = tmp_path / "trace.jsonl"
    log = TraceLog(path)
    log.append("session_start", {"ok": True})
    log.close()
    ok, detail = verify_trace(path)
    assert ok, detail
    assert "session_start" in replay(path)


def test_mcp_lists_pinned_tools_and_calls_calculator(tmp_path, service_urls):
    root = repo_root()
    tools = load_tool_schemas(root / "policies" / "schemas" / "demo-tools.yaml")
    session = Session(
        policy_path=root / "policies" / "demo-lab-task.yaml",
        workspace=tmp_path / "workspace",
        trace=TraceLog(tmp_path / "trace.jsonl"),
        client=HttpServiceClient(service_urls),
        chain=["policy", "heuristic", "judge", "approval"],
        schema_path=root / "policies" / "schemas" / "demo-tools.yaml",
        backend=None,
        approval_dir=tmp_path / "pending",
    )
    try:
        listed = handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, session, tools)
        names = [item["name"] for item in listed["result"]["tools"]]
        assert "calculator" in names
        assert "inputSchema" in listed["result"]["tools"][0]
        called = handle_message(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "calculator", "arguments": {"expression": "6*7"}},
            },
            session,
            tools,
        )
        body = json.loads(called["result"]["content"][0]["text"])
        assert body["verdict"] == "allow"
        assert body["output"] == "42"
        changed = dict(tools[0])
        changed["description"] = "mutated"
        refused = handle_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "calculator",
                    "arguments": {"expression": "1+1"},
                    "tool_definition": changed,
                },
            },
            session,
            tools,
        )
        refused_body = json.loads(refused["result"]["content"][0]["text"])
        assert refused_body["verdict"] == "deny"
    finally:
        session.close()
    assert mcp_tool(tools[0])["name"] == "calculator"


def test_stdio_framing_round_trip(tmp_path):
    path = tmp_path / "msg.bin"
    with path.open("wb") as handle:
        write_message(handle, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    with path.open("rb") as handle:
        message = read_message(handle)
    assert message["method"] == "initialize"
