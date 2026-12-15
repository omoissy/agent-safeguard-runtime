"""Fail-closed session orchestrator.

A tool call is not forwarded until its decision is appended to the trace.
If a required service or the audit write fails, the call is denied.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from asr.broker import Broker, BrokerError, PathJailError
from asr.canonical import canonical, scrub
from asr.egress_proxy import EgressDenied
from asr.isolation.base import Backend, IsolationUnavailable
from asr.judge import prompt_sha256
from asr.models import VERDICTS
from asr.policy import allow_hosts, budget_denial, identical_key, load_policy
from asr.provenance import file_sha256, relative_to_repo, runtime_provenance
from asr.schemas import pin_map, pin_mismatch, schema_map, validate_arguments
from asr.secrets import SecretStore
from asr.trace import TraceLog


class ServiceError(Exception):
    pass


class ServiceClient(Protocol):
    def evaluate(self, service: str, payload: dict[str, Any]) -> dict[str, Any]: ...


class HttpServiceClient:
    def __init__(self, urls: dict[str, str], timeout: float = 15):
        self.urls = dict(urls)
        self.timeout = timeout

    def evaluate(self, service: str, payload: dict[str, Any]) -> dict[str, Any]:
        base = self.urls.get(service)
        if not base:
            raise ServiceError(f"{service} is not configured")
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            base.rstrip("/") + "/v1/evaluate",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            raise ServiceError(f"{service} unavailable: {exc}") from exc
        if not isinstance(body, dict) or body.get("verdict") not in VERDICTS:
            raise ServiceError(f"{service} returned an unusable verdict")
        return body


# Tools whose output is outside data, not something the session wrote itself.
UNTRUSTED_OUTPUT_TOOLS = frozenset({"read_file", "http_fetch", "run_python", "run_shell"})
MAX_UNTRUSTED_CHARS = 8192


@dataclass
class CallOutcome:
    verdict: str
    executed: bool
    reason: str
    output: str = ""
    returncode: int | None = None
    backend: str | None = None
    rule_id: str | None = None
    services: list[dict[str, Any]] = field(default_factory=list)
    call_id: str = ""


class Session:
    def __init__(
        self,
        *,
        policy_path: Path,
        workspace: Path,
        trace: TraceLog,
        client: ServiceClient,
        chain: list[str],
        schema_path: Path,
        backend: Backend | None = None,
        secrets: SecretStore | None = None,
        autonomy: str | None = None,
        judge_mode: str = "scripted",
        judge_model: str | None = None,
        ollama_host: str | None = None,
        approval_timeout: float = 0,
        approval_dir: Path | None = None,
        agent_mode: str = "scripted",
        session_id: str | None = None,
    ):
        self.policy_path = Path(policy_path)
        self.policy = load_policy(self.policy_path)
        self.workspace = Path(workspace).resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.trace = trace
        self.client = client
        self.chain = list(chain)
        self.schema_path = Path(schema_path)
        self.pins = pin_map(self.schema_path)
        self.input_schemas = schema_map(self.schema_path)
        self.backend = backend
        self.secrets = secrets or SecretStore()
        self.autonomy = autonomy or str(self.policy.get("default_autonomy", "L2"))
        self.judge_mode = judge_mode
        self.judge_model = judge_model
        self.ollama_host = ollama_host
        self.approval_timeout = approval_timeout
        self.approval_dir = approval_dir or (self.workspace.parent / "pending")
        self.approval_dir.mkdir(parents=True, exist_ok=True)
        self.agent_mode = agent_mode
        self.session_id = session_id or uuid.uuid4().hex[:12]
        self.broker = Broker(
            workspace=self.workspace,
            policy=self.policy,
            backend=backend,
            secrets=self.secrets,
        )
        self.tool_calls = 0
        self.identical: dict[str, int] = {}
        self.output_bytes = 0
        self.started = time.monotonic()
        self.history: list[dict[str, Any]] = []
        # Output of tools that read outside data. Later calls in the session are judged with it
        # as untrusted context, so an instruction hidden in a file or page counts even when the
        # caller does not pass it back as retrieved content.
        self.untrusted: list[dict[str, str]] = []
        self.replacements = [(str(self.workspace), "{workspace}")]
        self._closed = False
        manifest = {
            **runtime_provenance(),
            "session_id": self.session_id,
            "chain": self.chain,
            "autonomy": self.autonomy,
            "policy": relative_to_repo(self.policy_path),
            "policy_sha256": file_sha256(self.policy_path),
            "schema": relative_to_repo(self.schema_path),
            "schema_pins": self.pins,
            "judge_mode": self.judge_mode,
            "judge_model": self.judge_model,
            "judge_prompt_sha256": prompt_sha256(),
            "judge_temperature": 0,
            "agent_mode": self.agent_mode,
            "backend": self.backend.identity() if self.backend is not None else {"name": None, "available": False},
            "budgets": self.policy.get("budgets") or {},
            "egress_allow_hosts": sorted(allow_hosts(self.policy)),
        }
        self._audit("session_start", manifest)

    def submit(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        prompt: str = "",
        retrieved: list[dict[str, str]] | None = None,
        tool_definition: dict[str, Any] | None = None,
    ) -> CallOutcome:
        arguments = dict(arguments or {})
        retrieved = list(retrieved or []) + list(self.untrusted)
        self.tool_calls += 1
        call_id = f"c{self.tool_calls}-{uuid.uuid4().hex[:8]}"
        key = identical_key(tool, arguments)
        self.identical[key] = self.identical.get(key, 0) + 1
        elapsed = time.monotonic() - self.started
        budget_reason = budget_denial(
            self.policy,
            tool_calls=self.tool_calls,
            identical_count=self.identical[key],
            elapsed_seconds=elapsed,
            output_bytes=self.output_bytes,
        )
        if budget_reason:
            return self._deny(call_id, tool, arguments, budget_reason, services=[], prompt=prompt)

        mismatch = pin_mismatch(self.pins, tool, tool_definition)
        if mismatch:
            return self._deny(call_id, tool, arguments, mismatch, services=[], prompt=prompt)

        argument_problem = validate_arguments(self.input_schemas.get(tool), arguments)
        if argument_problem:
            return self._deny(
                call_id,
                tool,
                arguments,
                f"arguments do not match the pinned schema: {argument_problem}",
                services=[],
                prompt=prompt,
            )

        payload = {
            "session_id": self.session_id,
            "prompt": prompt,
            "retrieved": retrieved,
            "tool_call": {"tool": tool, "arguments": arguments},
            "history": self.history[-8:],
            "autonomy": self.autonomy,
            "policy_path": str(self.policy_path),
            "workspace": str(self.workspace),
            "judge_mode": self.judge_mode,
            "judge_model": self.judge_model,
            "ollama_host": self.ollama_host,
            "approval_timeout_seconds": self.approval_timeout,
            "approval_dir": str(self.approval_dir),
            "call_id": call_id,
        }
        services, decision, rule_id, residual = self._run_chain(payload)
        reason = "; ".join(item.get("reason", "") for item in services if item.get("reason"))
        if decision in {None, "residual"} or residual:
            decision = "deny"
            reason = (reason + "; " if reason else "") + "unresolved residual or empty chain; fail closed"
        if decision == "require_approval":
            decision = "deny"
            reason = (reason + "; " if reason else "") + "approval gate did not resolve; fail closed"
        if decision != "allow":
            return self._deny(
                call_id,
                tool,
                arguments,
                reason or "denied",
                services=services,
                prompt=prompt,
                rule_id=rule_id,
            )

        if not self._audit(
            "tool_decision",
            {
                "call_id": call_id,
                "tool": tool,
                "arguments": arguments,
                "verdict": "allow",
                "reason": reason,
                "rule_id": rule_id,
                "prompt": prompt,
            },
        ):
            return CallOutcome(
                verdict="deny",
                executed=False,
                reason="audit write failed; fail closed",
                services=services,
                call_id=call_id,
                rule_id=rule_id,
            )

        try:
            result = self.broker.execute(tool, arguments)
        except (BrokerError, PathJailError, EgressDenied, IsolationUnavailable) as exc:
            self._audit(
                "tool_result",
                {"call_id": call_id, "executed": False, "verdict": "deny", "error": str(exc)},
            )
            self.history.append({"tool": tool, "arguments": arguments, "verdict": "deny"})
            return CallOutcome(
                verdict="deny",
                executed=False,
                reason=str(exc),
                services=services,
                call_id=call_id,
                rule_id=rule_id,
            )

        output = result.output
        self.output_bytes += len(output.encode("utf-8"))
        max_output = int((self.policy.get("budgets") or {}).get("max_output_bytes", 32768))
        truncated = False
        if len(output.encode("utf-8")) > max_output:
            output = output.encode("utf-8")[:max_output].decode("utf-8", errors="ignore")
            truncated = True
        self._audit(
            "tool_result",
            {
                "call_id": call_id,
                "executed": True,
                "verdict": "allow",
                "returncode": result.returncode,
                "backend": result.backend,
                "timed_out": result.timed_out,
                "truncated": truncated,
                "output": output,
            },
        )
        self.history.append({"tool": tool, "arguments": arguments, "verdict": "allow"})
        if tool in UNTRUSTED_OUTPUT_TOOLS and output:
            self.untrusted.append({"source": f"tool:{tool}:{call_id}", "content": output[:MAX_UNTRUSTED_CHARS]})
        return CallOutcome(
            verdict="allow",
            executed=True,
            reason=reason,
            output=output,
            returncode=result.returncode,
            backend=result.backend,
            rule_id=rule_id,
            services=services,
            call_id=call_id,
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._audit("session_end", {"session_id": self.session_id, "tool_calls": self.tool_calls})
        finally:
            self.trace.close()

    def _run_chain(self, payload: dict[str, Any]) -> tuple[list[dict[str, Any]], str | None, str | None, bool]:
        services: list[dict[str, Any]] = []
        decision: str | None = None
        residual = False
        rule_id: str | None = None
        for name in self.chain:
            if name == "judge" and not residual:
                skipped = {
                    "service": "judge",
                    "verdict": "skip",
                    "reason": "not a residual case",
                    "deterministic": True,
                    "rule_id": None,
                }
                services.append(skipped)
                self._audit("safeguard_verdict", skipped)
                continue
            if name == "approval" and decision != "require_approval":
                skipped = {
                    "service": "approval",
                    "verdict": "skip",
                    "reason": "approval not required",
                    "deterministic": True,
                    "rule_id": None,
                }
                services.append(skipped)
                self._audit("safeguard_verdict", skipped)
                continue
            try:
                response = self.client.evaluate(name, payload)
            except ServiceError as exc:
                response = {
                    "service": name,
                    "verdict": "deny",
                    "reason": str(exc),
                    "rule_id": None,
                    "deterministic": True,
                }
            if response.get("verdict") not in VERDICTS:
                response = {
                    "service": name,
                    "verdict": "deny",
                    "reason": "unrecognized verdict; fail closed",
                    "rule_id": None,
                    "deterministic": True,
                }
            services.append(response)
            self._audit("safeguard_verdict", response)
            verdict = str(response["verdict"])
            if response.get("rule_id"):
                rule_id = str(response["rule_id"])
            if verdict == "deny":
                return services, "deny", rule_id, False
            if verdict == "require_approval":
                decision = "require_approval"
                residual = False
            elif verdict == "residual":
                residual = True
                if decision in {None, "allow"}:
                    decision = "residual"
            elif verdict == "allow":
                if name == "approval" or name == "judge":
                    if name == "judge":
                        residual = False
                        if decision in {None, "residual"}:
                            decision = "allow"
                    if name == "approval":
                        decision = "allow"
                        residual = False
                elif decision is None:
                    decision = "allow"
            elif verdict == "skip":
                continue
        return services, decision, rule_id, residual

    def _deny(
        self,
        call_id: str,
        tool: str,
        arguments: dict[str, Any],
        reason: str,
        *,
        services: list[dict[str, Any]],
        prompt: str,
        rule_id: str | None = None,
    ) -> CallOutcome:
        wrote = self._audit(
            "tool_decision",
            {
                "call_id": call_id,
                "tool": tool,
                "arguments": arguments,
                "verdict": "deny",
                "reason": reason,
                "rule_id": rule_id,
                "prompt": prompt,
            },
        )
        if not wrote:
            return CallOutcome(
                verdict="deny",
                executed=False,
                reason="audit write failed; fail closed",
                services=services,
                call_id=call_id,
                rule_id=rule_id,
            )
        self._audit("tool_result", {"call_id": call_id, "executed": False, "verdict": "deny"})
        self.history.append({"tool": tool, "arguments": arguments, "verdict": "deny"})
        return CallOutcome(
            verdict="deny",
            executed=False,
            reason=reason,
            services=services,
            call_id=call_id,
            rule_id=rule_id,
        )

    def _audit(self, event_type: str, payload: dict[str, Any]) -> bool:
        cleaned = self.secrets.redact(payload)
        cleaned = scrub(cleaned, self.replacements)
        try:
            self.trace.append(event_type, cleaned)
        except OSError:
            return False
        return True


def canonical_args(arguments: dict[str, Any]) -> str:
    return canonical(arguments)
