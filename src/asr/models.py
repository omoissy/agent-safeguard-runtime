"""Boundary objects for safeguard requests and responses."""

from __future__ import annotations

from collections.abc import Collection
from typing import Any, Literal, TypeGuard, get_args

from pydantic import BaseModel, ConfigDict, Field

Verdict = Literal["allow", "deny", "require_approval", "residual", "skip"]
VERDICTS: frozenset[str] = frozenset(get_args(Verdict))


def is_verdict(value: object) -> TypeGuard[Verdict]:
    return isinstance(value, str) and value in VERDICTS


def to_verdict(value: object, *, allowed: Collection[Verdict] = tuple(get_args(Verdict))) -> Verdict:
    """Return value as a Verdict when it is one of `allowed`, otherwise "deny" (fail closed)."""
    if is_verdict(value) and value in allowed:
        return value
    return "deny"


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="ignore")

    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class EvaluateRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    session_id: str
    prompt: str = ""
    retrieved: list[dict[str, str]] = Field(default_factory=list)
    tool_call: ToolCall
    history: list[dict[str, Any]] = Field(default_factory=list)
    autonomy: str | None = None
    policy_path: str | None = None
    workspace: str
    judge_mode: str = "scripted"
    judge_model: str | None = None
    ollama_host: str | None = None
    approval_timeout_seconds: float = 0
    approval_dir: str | None = None
    call_id: str


class EvaluateResponse(BaseModel):
    service: str
    verdict: Verdict
    reason: str
    rule_id: str | None = None
    deterministic: bool = True
    details: dict[str, Any] = Field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return self.model_dump()
