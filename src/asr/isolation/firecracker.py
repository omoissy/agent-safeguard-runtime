"""Firecracker adapter stub. It does not boot a guest and it always fails closed."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from asr.isolation.base import Backend, ExecResult, IsolationUnavailable


class FirecrackerBackend(Backend):
    name = "firecracker"
    tier = "C"
    shares_host_kernel = False
    is_microvm = True
    implemented = False

    def available(self) -> bool:
        return False

    def identity(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tier": self.tier,
            "isolation_class": "microvm",
            "shares_host_kernel": False,
            "is_microvm": True,
            "implemented": False,
            "available": False,
            "note": "Untested stub. No guest was booted. Calls fail closed.",
        }

    def run_python(self, code: str, workspace: Path, timeout: float) -> ExecResult:
        raise IsolationUnavailable("Firecracker backend is an untested stub and refuses to run")

    def run_shell(self, command: str, workspace: Path, timeout: float) -> ExecResult:
        raise IsolationUnavailable("Firecracker backend is an untested stub and refuses to run")
