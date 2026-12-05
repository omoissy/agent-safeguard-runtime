"""Backend selection. gVisor and Firecracker are never the default."""

from __future__ import annotations

from typing import Any

from asr.isolation.base import Backend
from asr.isolation.bwrap import BwrapBackend
from asr.isolation.docker_runc import DockerRuncBackend
from asr.isolation.firecracker import FirecrackerBackend
from asr.isolation.gvisor import GVisorBackend


def catalog() -> list[Backend]:
    return [BwrapBackend(), DockerRuncBackend(), GVisorBackend(), FirecrackerBackend()]


def select_default() -> Backend | None:
    """Strongest Tier A backend this process can actually use.

    Bubblewrap wins when it runs, because that is the executed path.
    Docker/runc is next. gVisor and Firecracker are opt-in and are not returned here.
    """
    bwrap = BwrapBackend()
    if bwrap.available():
        return bwrap
    docker = DockerRuncBackend()
    if docker.available():
        return docker
    return None


def get_backend(name: str | None) -> Backend | None:
    if name in (None, "", "default"):
        return select_default()
    for backend in catalog():
        if backend.name == name:
            return backend
    return None


def describe_backends() -> list[dict[str, Any]]:
    return [backend.identity() for backend in catalog()]
