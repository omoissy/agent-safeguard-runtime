"""Bubblewrap backend. User namespaces on the host kernel. This is not a microVM."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
from functools import lru_cache
from pathlib import Path
from typing import Any

from asr.canonical import sha256_file
from asr.isolation.base import Backend, ExecResult, IsolationUnavailable
from asr.isolation.limits import REQUESTED_LIMITS, RLIMIT_WRAPPER
from asr.isolation.seccomp import compile_denylist, pipe_bytes

PYTHON_BIN = "/usr/bin/python3"
SHELL_BIN = "/bin/sh"


class BwrapBackend(Backend):
    name = "bwrap"
    tier = "A"
    shares_host_kernel = True
    is_microvm = False

    def __init__(self) -> None:
        self._bpf: bytes | None | bool = False  # False means not compiled yet

    def available(self) -> bool:
        return _bwrap_probe()

    def identity(self) -> dict[str, Any]:
        binary = shutil.which("bwrap")
        version = _bwrap_version()
        seccomp_state = "denylist" if self._bpf_bytes() else "not applied"
        return {
            "name": self.name,
            "tier": self.tier,
            "isolation_class": "user-namespace",
            "shares_host_kernel": True,
            "is_microvm": False,
            "is_container": False,
            "implemented": True,
            "available": self.available(),
            "binary": binary,
            "binary_sha256": sha256_file(Path(binary)) if binary else None,
            "version": version,
            "seccomp": seccomp_state,
            "network": "none",
            "limits": dict(REQUESTED_LIMITS),
            "note": "Tier A shares the host kernel. It is not gVisor and it is not a microVM.",
        }

    def _bpf_bytes(self) -> bytes | None:
        if self._bpf is False:
            self._bpf = compile_denylist()
        return self._bpf if isinstance(self._bpf, bytes) else None

    def run_python(self, code: str, workspace: Path, timeout: float) -> ExecResult:
        argv = [PYTHON_BIN, "-I", "-c", RLIMIT_WRAPPER, PYTHON_BIN, "-I", "-c", code]
        return self._spawn(argv, workspace, timeout)

    def run_shell(self, command: str, workspace: Path, timeout: float) -> ExecResult:
        argv = [PYTHON_BIN, "-I", "-c", RLIMIT_WRAPPER, SHELL_BIN, "-c", command]
        return self._spawn(argv, workspace, timeout)

    def _spawn(self, argv: list[str], workspace: Path, timeout: float) -> ExecResult:
        if not self.available():
            raise IsolationUnavailable("bubblewrap is not usable on this machine")
        workspace = workspace.resolve()
        workspace.mkdir(parents=True, exist_ok=True)
        command = [
            "bwrap",
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--die-with-parent",
            *_ro_binds(),
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
            str(workspace),
            "/workspace",
            "--chdir",
            "/workspace",
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/workspace",
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--setenv",
            "PYTHONDONTWRITEBYTECODE",
            "1",
        ]
        pass_fds: tuple[int, ...] = ()
        bpf = self._bpf_bytes()
        seccomp_fd = -1
        if bpf:
            seccomp_fd = pipe_bytes(bpf)
            command.extend(["--seccomp", str(seccomp_fd)])
            pass_fds = (seccomp_fd,)
        command.append("--")
        command.extend(argv)
        try:
            proc = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=pass_fds,
                start_new_session=True,
            )
        except OSError as exc:
            raise IsolationUnavailable(f"bubblewrap failed to start: {exc}") from exc
        finally:
            if seccomp_fd >= 0:
                os.close(seccomp_fd)
        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            stdout, stderr = proc.communicate()
        return ExecResult(
            returncode=proc.returncode if proc.returncode is not None else 1,
            stdout=stdout.decode("utf-8", errors="replace")[:65536],
            stderr=stderr.decode("utf-8", errors="replace")[:65536],
            timed_out=timed_out,
            backend=self.name,
        )


def _ro_binds() -> list[str]:
    args: list[str] = []
    for path in ("/usr", "/lib", "/lib64", "/bin", "/sbin"):
        if Path(path).exists():
            args.extend(["--ro-bind", path, path])
    for path in ("/etc/ssl", "/etc/alternatives"):
        if Path(path).exists():
            args.extend(["--ro-bind", path, path])
    return args


@lru_cache(maxsize=1)
def _bwrap_probe() -> bool:
    if shutil.which("bwrap") is None:
        return False
    if not Path(PYTHON_BIN).exists() or not Path("/bin/true").exists():
        return False
    command = [
        "bwrap",
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        *_ro_binds(),
        "--",
        "/bin/true",
    ]
    try:
        completed = subprocess.run(command, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0


@lru_cache(maxsize=1)
def _bwrap_version() -> str | None:
    if shutil.which("bwrap") is None:
        return None
    try:
        completed = subprocess.run(["bwrap", "--version"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (completed.stdout or completed.stderr).strip()
    return text or None
