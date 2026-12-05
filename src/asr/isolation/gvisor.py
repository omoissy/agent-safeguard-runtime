"""gVisor adapter. Used only when selected explicitly and runsc is installed.

It is not the default. A missing runtime skips fixtures; it does not count as a pass.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from asr.isolation.base import ExecResult, IsolationUnavailable
from asr.isolation.docker_runc import DockerRuncBackend


class GVisorBackend(DockerRuncBackend):
    name = "gvisor"
    tier = "B"
    shares_host_kernel = False
    is_microvm = False

    def available(self) -> bool:
        if shutil.which("runsc") is None:
            return False
        return super().available()

    def identity(self) -> dict[str, Any]:
        data = super().identity()
        data.update(
            {
                "name": self.name,
                "tier": "B",
                "isolation_class": "user-space-kernel",
                "shares_host_kernel": False,
                "is_container": False,
                "runtime": "runsc",
                "note": "gVisor intercepts syscalls in a user-space kernel. Not selected unless requested.",
            }
        )
        return data

    def command_for(self, argv: list[str], workspace: Path) -> list[str]:
        command = super().command_for(argv, workspace)
        # docker run --rm --runtime runsc ...
        command = command[:3] + ["--runtime", "runsc"] + command[3:]
        return command

    def _run(self, argv: list[str], workspace: Path, timeout: float) -> ExecResult:
        if shutil.which("runsc") is None:
            raise IsolationUnavailable("runsc is not installed; gVisor backend refuses to run")
        return super()._run(argv, workspace, timeout)


def runsc_version() -> str | None:
    if shutil.which("runsc") is None:
        return None
    try:
        completed = subprocess.run(["runsc", "--version"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (completed.stdout or completed.stderr).strip() or None
