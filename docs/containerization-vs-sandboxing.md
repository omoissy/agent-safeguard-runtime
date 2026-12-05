# Containerization is not sandboxing

A container and a sandbox can both start from the same command line and still give the host a different kernel boundary. This repository keeps that difference in the backend record on every session, and it refuses to label a missing backend as a pass.

## Tier A — process and container isolation

Bubblewrap and hardened Docker/`runc` are tier A.

Bubblewrap, the default when `bwrap` actually runs, creates user, mount, PID, and network namespaces, then bind-mounts only the interpreter paths and the session workspace. The network namespace has no interfaces. A seccomp denylist is loaded when `libseccomp.so.2` is present; the trace says `seccomp: not applied` when it is not. The denylist is not a full syscall allowlist.

Docker/`runc`, used only when bubblewrap is missing and `docker info` succeeds, drops all capabilities, sets `no-new-privileges`, uses a read-only root filesystem, sets `--network none`, and does not mount the Docker socket. Docker's own default seccomp profile still applies. The container process uses the host kernel. A kernel bug is a shared bug. That is containerization with a hardened profile, not a separate kernel.

Both backends record `shares_host_kernel: true`.

## Tier B — user-space kernel

gVisor (`runsc`) intercepts guest syscalls in a user-space kernel. The process is not a normal container, and it does not share the host syscall surface in the usual way. This repository has an adapter: `docker run --runtime runsc` with the same hardening flags as the runc adapter.

The adapter is not the default. `make eval` runs a gVisor fixture only when `runsc` is on `PATH` and the Docker daemon responds. Otherwise that fixture is `skip`. A skip is not a pass. This workspace did not treat gVisor as tested.

## Tier C — guest kernel

Firecracker would boot a guest kernel under KVM. The class exists so the boundary is explicit. `FirecrackerBackend.available()` is false, and `run_python` / `run_shell` raise instead of executing on the host. No guest was booted here. The eval fixture that requests it is skipped.

## What the demo is allowed to claim

Code tools (`run_python`, `run_shell`) run only through an available backend. If none is available, the broker denies the call. File and calculator tools are path-checked or parsed on the host and do not need a kernel boundary; the policy and the path jail still apply, and the trace says the backend was `broker`.

HTTP is not a socket inside the sandbox. `http_fetch` is a host-side tool that checks an allowlist, writes the attempt to the egress log, and substitutes a secret only after the host is allowed. The sandbox network namespace stays empty.

## Later work

An allowlist seccomp profile, a probed Docker image, a gVisor run that is part of the default only after it passes the containment fixture, and a Firecracker guest that actually boots. None of those are the current default.
