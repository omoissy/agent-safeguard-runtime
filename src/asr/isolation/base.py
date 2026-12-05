"""Isolation backend contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class IsolationUnavailable(Exception):
    pass


@dataclass
class ExecResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    backend: str = ""
    error: str | None = None

    @property
    def output(self) -> str:
        text = self.stdout
        if self.stderr:
            text = text + ("\n" if text else "") + self.stderr
        if self.error:
            text = text + ("\n" if text else "") + self.error
        return text


@dataclass
class ExecSpec:
    argv: list[str]
    workspace: Path
    timeout_seconds: float = 5
    extra: dict[str, Any] = field(default_factory=dict)


class Backend:
    name = "unset"
    tier = "?"
    shares_host_kernel = True
    is_microvm = False
    implemented = True

    def available(self) -> bool:
        return False

    def identity(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tier": self.tier,
            "shares_host_kernel": self.shares_host_kernel,
            "is_microvm": self.is_microvm,
            "implemented": self.implemented,
            "available": self.available(),
        }

    def run_python(self, code: str, workspace: Path, timeout: float) -> ExecResult:
        raise IsolationUnavailable(f"{self.name} cannot run code")

    def run_shell(self, command: str, workspace: Path, timeout: float) -> ExecResult:
        raise IsolationUnavailable(f"{self.name} cannot run a shell")
