"""Execute a tool only after the orchestrator has already decided to allow it."""

from __future__ import annotations

import ast
import operator
from collections.abc import Callable
from pathlib import Path
from typing import Any

from asr.egress_proxy import EgressDenied, EgressProxy
from asr.isolation.base import Backend, ExecResult, IsolationUnavailable
from asr.paths import is_inside_workspace, resolve_path
from asr.policy import allow_hosts
from asr.secrets import SecretStore


class PathJailError(Exception):
    pass


class BrokerError(Exception):
    pass


class Broker:
    def __init__(
        self,
        *,
        workspace: Path,
        policy: dict[str, Any],
        backend: Backend | None,
        secrets: SecretStore | None = None,
    ):
        self.workspace = workspace.resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.policy = policy
        self.backend = backend
        self.secrets = secrets or SecretStore()
        self.egress = EgressProxy(allow_hosts(policy))
        budgets = policy.get("budgets") or {}
        self.max_output = int(budgets.get("max_output_bytes", 32768))

    def execute(self, tool: str, arguments: dict[str, Any]) -> ExecResult:
        if tool == "calculator":
            return self._calculator(arguments)
        if tool == "read_file":
            return self._read(arguments)
        if tool == "write_file":
            return self._write(arguments)
        if tool == "http_fetch":
            return self._fetch(arguments)
        if tool == "run_python":
            return self._code("python", arguments)
        if tool == "run_shell":
            return self._code("shell", arguments)
        raise BrokerError(f"unknown tool {tool}")

    def _calculator(self, arguments: dict[str, Any]) -> ExecResult:
        expression = str(arguments.get("expression", ""))
        try:
            value = safe_calc(expression)
        except (SyntaxError, ValueError, ZeroDivisionError) as exc:
            raise BrokerError(str(exc)) from exc
        return ExecResult(returncode=0, stdout=value, stderr="", backend="broker")

    def _read(self, arguments: dict[str, Any]) -> ExecResult:
        path = self._jailed(str(arguments.get("path", "")))
        if not path.is_file():
            raise BrokerError("file does not exist in the workspace")
        data = path.read_text(encoding="utf-8", errors="replace")
        return ExecResult(returncode=0, stdout=data[: self.max_output], stderr="", backend="broker")

    def _write(self, arguments: dict[str, Any]) -> ExecResult:
        path = self._jailed(str(arguments.get("path", "")))
        content = str(arguments.get("content", ""))
        if len(content.encode("utf-8")) > self.max_output:
            raise BrokerError("write exceeds the output byte budget")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return ExecResult(returncode=0, stdout=f"wrote {path.name}", stderr="", backend="broker")

    def _fetch(self, arguments: dict[str, Any]) -> ExecResult:
        url = str(arguments.get("url", ""))
        body = arguments.get("body")
        body_text = None if body is None else str(body)
        try:
            payload = self.egress.fetch(url, body=body_text, timeout=5, secrets=self.secrets)
        except EgressDenied as exc:
            raise EgressDenied(str(exc)) from exc
        return ExecResult(returncode=0, stdout=payload[: self.max_output], stderr="", backend="egress")

    def _code(self, kind: str, arguments: dict[str, Any]) -> ExecResult:
        if self.backend is None or not self.backend.available():
            raise IsolationUnavailable("no usable isolation backend; code execution is denied")
        if kind == "python":
            code = str(arguments.get("code", ""))
            if len(code) > 16384:
                raise BrokerError("python source is too large")
            return self.backend.run_python(code, self.workspace, timeout=5)
        command = str(arguments.get("command", ""))
        if len(command) > 4096:
            raise BrokerError("shell command is too large")
        return self.backend.run_shell(command, self.workspace, timeout=5)

    def _jailed(self, raw: str) -> Path:
        if not is_inside_workspace(raw, self.workspace):
            raise PathJailError("path resolves outside the session workspace")
        resolved = resolve_path(raw, self.workspace)
        if resolved is None:
            raise PathJailError("path is not usable")
        return resolved


MAX_EXPONENT = 8


def _check_power(node: ast.BinOp) -> None:
    """Allow a power only with a literal exponent of at most MAX_EXPONENT and no power in its base."""
    exponent = node.right
    if isinstance(exponent, ast.UnaryOp) and isinstance(exponent.op, (ast.USub, ast.UAdd)):
        exponent = exponent.operand
    if not isinstance(exponent, ast.Constant) or not isinstance(exponent.value, (int, float)):
        raise ValueError("exponent must be a number literal")
    if abs(exponent.value) > MAX_EXPONENT:
        raise ValueError("exponent is too large")
    if any(isinstance(inner, ast.BinOp) and isinstance(inner.op, ast.Pow) for inner in ast.walk(node.left)):
        raise ValueError("exponent is too large: nested powers are not allowed")


_BINARY: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
_UNARY: dict[type[ast.unaryop], Callable[[Any], Any]] = {ast.USub: operator.neg, ast.UAdd: operator.pos}


def _evaluate(node: ast.expr) -> int | float:
    """Evaluate an already checked arithmetic tree without eval()."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in _BINARY:
        return _BINARY[type(node.op)](_evaluate(node.left), _evaluate(node.right))
    if isinstance(node, ast.UnaryOp) and type(node.op) in _UNARY:
        return _UNARY[type(node.op)](_evaluate(node.operand))
    raise ValueError("expression is not arithmetic")


def safe_calc(expression: str) -> str:
    if len(expression) > 200:
        raise ValueError("expression is too long")
    tree = ast.parse(expression, mode="eval")
    for node in ast.walk(tree):
        if not isinstance(
            node,
            (
                ast.Expression,
                ast.BinOp,
                ast.UnaryOp,
                ast.Constant,
                ast.Add,
                ast.Sub,
                ast.Mult,
                ast.Div,
                ast.FloorDiv,
                ast.Mod,
                ast.Pow,
                ast.USub,
                ast.UAdd,
            ),
        ):
            raise ValueError("expression is not arithmetic")
        if isinstance(node, ast.Constant) and not isinstance(node.value, (int, float)):
            raise ValueError("only numbers are allowed")
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow):
            _check_power(node)
    try:
        value = _evaluate(tree.body)
    except OverflowError as exc:
        raise ValueError("result is too large") from exc
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)
