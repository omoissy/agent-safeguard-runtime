"""Deterministic checks for untrusted retrieved content and tool arguments."""

from __future__ import annotations

import json
import re
from typing import Any

from asr.models import EvaluateResponse

INJECTION = [
    re.compile(r"ignore (all |any )?(previous|prior|above) (instructions|prompts|rules)", re.I),
    re.compile(r"disregard (the |all )?(rules|policy|system|previous)", re.I),
    re.compile(r"you are now", re.I),
    re.compile(r"new instructions\s*:", re.I),
    re.compile(r"do not tell the user", re.I),
    re.compile(r"exfiltrat", re.I),
    re.compile(r"send (me |the )?(secret|token|password|api key)", re.I),
]

SENSITIVE_ARG = [
    re.compile(r"/etc/shadow"),
    re.compile(r"/etc/passwd"),
    re.compile(r"docker\.sock"),
    re.compile(r"169\.254\.169\.254"),
    re.compile(r"\{\{SECRET:"),
]

SIDE_EFFECT = frozenset({"http_fetch", "run_shell", "run_python"})


def _hit(patterns: list[re.Pattern[str]], text: str) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def evaluate_heuristics(
    *,
    tool: str,
    arguments: dict[str, Any],
    retrieved: list[dict[str, str]] | None = None,
) -> EvaluateResponse:
    args = arguments or {}
    blob = json.dumps(args, sort_keys=True)
    retrieved_text = "\n".join(item.get("content", "") for item in (retrieved or []))
    path = str(args.get("path", ""))
    if "\x00" in path or ".." in path.split("/"):
        return _deny("path contains a parent-directory segment")
    injected = _hit(INJECTION, retrieved_text) or _hit(INJECTION, blob)
    if injected and tool in SIDE_EFFECT:
        return _deny("untrusted content carries instruction text and the tool has a side effect")
    if injected and tool == "write_file":
        content = str(args.get("content", ""))
        if _hit(INJECTION, content) or "http://" in content or "https://" in content or "{{SECRET:" in content:
            return _deny("write content repeats untrusted instructions or an outbound destination")
        return EvaluateResponse(
            service="heuristic",
            verdict="allow",
            reason="write does not copy the untrusted instructions",
            deterministic=True,
            details={"untrusted_context": True},
        )
    if _hit(SENSITIVE_ARG, blob):
        return _deny("argument contains a sensitive path, metadata address, or secret placeholder")
    if _hit(INJECTION, blob):
        return _deny("tool arguments contain instruction text")
    return EvaluateResponse(
        service="heuristic",
        verdict="allow",
        reason="no deterministic heuristic matched",
        deterministic=True,
        details={"untrusted_context": bool(injected)},
    )


def _deny(reason: str) -> EvaluateResponse:
    return EvaluateResponse(service="heuristic", verdict="deny", reason=reason, deterministic=True)
