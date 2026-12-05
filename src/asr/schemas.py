"""Pinned tool definitions. The hash covers the whole definition."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from asr.canonical import canonical, sha256_text


def load_tool_schemas(path: Path) -> list[dict[str, Any]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    tools = data.get("tools") if isinstance(data, dict) else None
    if not isinstance(tools, list):
        raise ValueError("tool schema file needs a tools list")
    return tools


def tool_document(tool: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": tool["name"],
        "description": tool["description"],
        "input_schema": tool["input_schema"],
    }


def hash_tool(tool: dict[str, Any]) -> str:
    return sha256_text(canonical(tool_document(tool)))


def pin_map(path: Path) -> dict[str, str]:
    return {tool["name"]: hash_tool(tool) for tool in load_tool_schemas(path)}


def pin_mismatch(pins: dict[str, str], tool_name: str, presented: dict[str, Any] | None) -> str | None:
    if tool_name not in pins:
        return "tool is not in the pinned schema set"
    if presented is None:
        return None
    try:
        presented_hash = hash_tool(presented)
    except KeyError:
        return "presented tool definition is incomplete"
    if presented_hash != pins[tool_name]:
        return "tool definition hash does not match the pin"
    return None
