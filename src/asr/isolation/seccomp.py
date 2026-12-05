"""Optional seccomp denylist via libseccomp. Absence is recorded, not treated as success."""

from __future__ import annotations

import ctypes
import errno
import os

from asr.provenance import repo_root

EMBEDDED = (
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "ptrace",
    "kexec_load",
    "kexec_file_load",
    "reboot",
    "swapon",
    "swapoff",
    "init_module",
    "finit_module",
    "delete_module",
    "open_by_handle_at",
    "unshare",
    "setns",
    "personality",
    "userfaultfd",
    "acct",
    "bpf",
)

SCMP_ACT_ALLOW = 0x7FFF0000


def _errno_action(code: int) -> int:
    return 0x00050000 | (code & 0xFFFF)


def denylist_names() -> list[str]:
    path = repo_root() / "profiles" / "seccomp-denylist.txt"
    if not path.is_file():
        return list(EMBEDDED)
    names = []
    for line in path.read_text(encoding="utf-8").splitlines():
        item = line.split("#", 1)[0].strip()
        if item:
            names.append(item)
    return names


def compile_denylist() -> bytes | None:
    try:
        lib = ctypes.CDLL("libseccomp.so.2")
    except OSError:
        return None
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_export_bpf.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.seccomp_export_bpf.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(SCMP_ACT_ALLOW)
    if not ctx:
        return None
    try:
        for name in denylist_names():
            number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if number < 0:
                continue
            added = lib.seccomp_rule_add(
                ctx,
                ctypes.c_uint32(_errno_action(errno.EPERM)),
                ctypes.c_int(number),
                ctypes.c_uint(0),
            )
            if added != 0:
                return None
        read_fd, write_fd = os.pipe()
        try:
            exported = lib.seccomp_export_bpf(ctx, write_fd)
            os.close(write_fd)
            write_fd = -1
            if exported != 0:
                return None
            chunks = []
            while True:
                block = os.read(read_fd, 4096)
                if not block:
                    break
                chunks.append(block)
        finally:
            if write_fd >= 0:
                os.close(write_fd)
            os.close(read_fd)
    finally:
        lib.seccomp_release(ctx)
    program = b"".join(chunks)
    if not program:
        return None
    return program


def pipe_bytes(payload: bytes) -> int:
    read_fd, write_fd = os.pipe()
    os.write(write_fd, payload)
    os.close(write_fd)
    return read_fd
