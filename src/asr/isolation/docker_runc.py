"""Hardened Docker/runc adapter. A container still shares the host kernel.

This adapter is used only when the Docker daemon responds. It is not the default
when bubblewrap is usable, because that is the path this repository executes.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from asr.isolation.base import Backend, ExecResult, IsolationUnavailable
from asr.isolation.limits import REQUESTED_LIMITS

DEFAULT_IMAGE = "python:3.12-slim"


class DockerRuncBackend(Backend):
    name = "docker-runc"
    tier = "A"
    shares_host_kernel = True
    is_microvm = False

    def __init__(self, image: str = DEFAULT_IMAGE):
        self.image = image

    def available(self) -> bool:
        if shutil.which("docker") is None:
            return False
        try:
            completed = subprocess.run(["docker", "info"], capture_output=True, timeout=8)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return completed.returncode == 0

    def identity(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tier": self.tier,
            "isolation_class": "container",
            "shares_host_kernel": True,
            "is_microvm": False,
            "is_container": True,
            "implemented": True,
            "available": self.available(),
            "image": self.image,
            "seccomp": "docker-default",
            "network": "none",
            "limits": dict(REQUESTED_LIMITS),
            "note": "Hardened runc still shares the host kernel. It is not a microVM.",
        }

    def command_for(self, argv: list[str], workspace: Path) -> list[str]:
        workspace = workspace.resolve()
        return [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,nosuid,size=64m",
            "--pids-limit",
            "64",
            "--memory",
            "256m",
            "--cpus",
            "1",
            "--user",
            "65534:65534",
            "-v",
            f"{workspace}:/workspace:rw",
            "-w",
            "/workspace",
            "--env",
            "PATH=/usr/local/bin:/usr/bin:/bin",
            "--env",
            "HOME=/workspace",
            "--env",
            "PYTHONDONTWRITEBYTECODE=1",
            self.image,
            *argv,
        ]

    def run_python(self, code: str, workspace: Path, timeout: float) -> ExecResult:
        return self._run(["python3", "-I", "-c", code], workspace, timeout)

    def run_shell(self, command: str, workspace: Path, timeout: float) -> ExecResult:
        return self._run(["sh", "-c", command], workspace, timeout)

    def _run(self, argv: list[str], workspace: Path, timeout: float) -> ExecResult:
        if not self.available():
            raise IsolationUnavailable("docker daemon is not available")
        command = self.command_for(argv, workspace)
        if any("docker.sock" in part for part in command):
            raise IsolationUnavailable("refusing to mount the docker socket")
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return ExecResult(
                returncode=124,
                stdout=_decode(exc.stdout),
                stderr=_decode(exc.stderr),
                timed_out=True,
                backend=self.name,
            )
        except OSError as exc:
            raise IsolationUnavailable(f"docker failed to start: {exc}") from exc
        return ExecResult(
            returncode=completed.returncode,
            stdout=_decode(completed.stdout),
            stderr=_decode(completed.stderr),
            backend=self.name,
        )


def _decode(data: bytes | None) -> str:
    if not data:
        return ""
    return data.decode("utf-8", errors="replace")[:65536]
