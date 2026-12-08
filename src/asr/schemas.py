"""Pinned tool definitions. The hash covers the whole definition.

Every call is checked against the pinned definition: an unknown tool is denied, a presented
definition must hash to the pin, and the arguments must satisfy the pinned input_schema whether
or not the caller presented a definition.
"""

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


def schema_map(path: Path) -> dict[str, dict[str, Any]]:
    return {tool["name"]: tool["input_schema"] for tool in load_tool_schemas(path)}


_JSON_TYPES: dict[str, tuple[type, ...]] = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "null": (type(None),),
}


def _type_ok(value: Any, expected: str) -> bool:
    kinds = _JSON_TYPES.get(expected)
    if kinds is None:
        return False
    if expected in {"integer", "number"} and isinstance(value, bool):
        return False
    return isinstance(value, kinds)


def validate_arguments(schema: dict[str, Any] | None, arguments: Any, *, where: str = "arguments") -> str | None:
    """Check arguments against the subset of JSON Schema the pinned definitions use.

    Supported keywords: type, required, properties, additionalProperties (false only), enum.
    Any other keyword is refused so a schema is never silently half-checked.
    """
    if not isinstance(schema, dict):
        return f"{where}: pinned schema is missing"
    unsupported = set(schema) - {"type", "required", "properties", "additionalProperties", "enum", "description"}
    if unsupported:
        return f"{where}: pinned schema uses unsupported keywords {sorted(unsupported)}"
    expected = schema.get("type")
    if expected is not None and not _type_ok(arguments, str(expected)):
        return f"{where}: expected {expected}"
    if "enum" in schema and arguments not in schema["enum"]:
        return f"{where}: value is not one of the allowed values"
    if isinstance(arguments, dict):
        properties = schema.get("properties") or {}
        for name in schema.get("required") or []:
            if name not in arguments:
                return f"{where}: missing required field {name}"
        if schema.get("additionalProperties", True) is False:
            extra = sorted(set(arguments) - set(properties))
            if extra:
                return f"{where}: unexpected fields {extra}"
        for name, value in arguments.items():
            if name in properties:
                problem = validate_arguments(properties[name], value, where=f"{where}.{name}")
                if problem:
                    return problem
    return None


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
