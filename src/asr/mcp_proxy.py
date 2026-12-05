"""Minimal stdio JSON-RPC proxy for the demo tools.

This is not a full MCP gateway. It mediates tools/list and tools/call.
"""

from __future__ import annotations

import json
from typing import Any, BinaryIO

from asr.orchestrator import Session
from asr.schemas import load_tool_schemas


def mcp_tool(tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": tool["name"],
        "description": tool["description"],
        "inputSchema": tool["input_schema"],
    }


def handle_message(message: dict[str, Any], session: Session, tools: list[dict[str, Any]]) -> dict[str, Any] | None:
    method = message.get("method")
    msg_id = message.get("id")
    if method == "initialize":
        return _result(
            msg_id,
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "asr", "version": "0.1.0"},
            },
        )
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return _result(msg_id, {"tools": [mcp_tool(tool) for tool in tools]})
    if method == "tools/call":
        params = message.get("params") or {}
        outcome = session.submit(
            str(params.get("name") or ""),
            dict(params.get("arguments") or {}),
            prompt=str(params.get("prompt") or ""),
            retrieved=list(params.get("retrieved") or []),
            tool_definition=params.get("tool_definition"),
        )
        body = {
            "verdict": outcome.verdict,
            "executed": outcome.executed,
            "output": outcome.output,
            "reason": outcome.reason,
        }
        return _result(
            msg_id,
            {
                "content": [{"type": "text", "text": json.dumps(body, sort_keys=True)}],
                "isError": outcome.verdict != "allow",
            },
        )
    if msg_id is None:
        return None
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "method not found"}}


def serve_stdio(session: Session, schema_path, stdin: BinaryIO, stdout: BinaryIO) -> None:
    tools = load_tool_schemas(schema_path)
    while True:
        message = read_message(stdin)
        if message is None:
            break
        response = handle_message(message, session, tools)
        if response is not None:
            write_message(stdout, response)


def read_message(stream: BinaryIO) -> dict[str, Any] | None:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if line == b"":
            return None
        if line in (b"\r\n", b"\n"):
            break
        decoded = line.decode("utf-8", errors="replace")
        if ":" not in decoded:
            continue
        key, value = decoded.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    length = int(headers.get("content-length", "0") or "0")
    if length <= 0:
        return None
    body = stream.read(length)
    return json.loads(body.decode("utf-8"))


def write_message(stream: BinaryIO, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload).encode("utf-8")
    stream.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii"))
    stream.write(raw)
    stream.flush()


def _result(msg_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}
