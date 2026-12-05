"""Boundary objects for safeguard requests and responses."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

Verdict = Literal["allow", "deny", "require_approval", "residual", "skip"]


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
