"""Resource-limit wrapper executed inside a sandbox, before the user program."""

from __future__ import annotations

RLIMIT_WRAPPER = """
import os
import resource
import sys
limits = [
    (resource.RLIMIT_CPU, (2, 2)),
    (resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024)),
    (resource.RLIMIT_FSIZE, (1000000, 1000000)),
    (resource.RLIMIT_NPROC, (64, 64)),
    (resource.RLIMIT_NOFILE, (64, 64)),
]
for resource_name, pair in limits:
    try:
        resource.setrlimit(resource_name, pair)
    except (ValueError, OSError):
        pass
os.execv(sys.argv[1], sys.argv[1:])
""".strip()

REQUESTED_LIMITS = {
    "cpu_seconds": 2,
    "address_space_bytes": 512 * 1024 * 1024,
    "file_size_bytes": 1000000,
    "nproc": 64,
    "nofile": 64,
}
