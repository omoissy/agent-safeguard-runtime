from pathlib import Path

from asr.isolation import get_backend, select_default
from asr.isolation.base import IsolationUnavailable
from asr.isolation.bwrap import BwrapBackend
from asr.isolation.docker_runc import DockerRuncBackend
from asr.isolation.firecracker import FirecrackerBackend
from asr.isolation.gvisor import GVisorBackend


def test_default_is_tier_a_only():
    backend = select_default()
    assert backend is None or backend.name in {"bwrap", "docker-runc"}
    assert get_backend("gvisor").name == "gvisor"
    assert get_backend("firecracker").available() is False


def test_docker_command_is_hardened(tmp_path):
    command = DockerRuncBackend().command_for(["python3", "-c", "print(1)"], tmp_path)
    assert command[0] == "docker"
    assert "--network" in command and command[command.index("--network") + 1] == "none"
    assert "--cap-drop" in command and "ALL" in command
    assert "no-new-privileges" in command
    assert "--read-only" in command
    assert "--pids-limit" in command
    assert not any("docker.sock" in part for part in command)


def test_gvisor_command_selects_runsc(tmp_path):
    command = GVisorBackend().command_for(["python3", "-c", "print(1)"], tmp_path)
    assert "--runtime" in command
    assert command[command.index("--runtime") + 1] == "runsc"


def test_firecracker_refuses():
    backend = FirecrackerBackend()
    try:
        backend.run_python("print(1)", Path("/tmp"), 1)
    except IsolationUnavailable as exc:
        assert "stub" in str(exc)
    else:
        raise AssertionError("firecracker stub should refuse")


def test_bwrap_hides_host_files(tmp_path):
    backend = BwrapBackend()
    if not backend.available():
        import pytest

        pytest.skip("bubblewrap is not usable")
    marker = tmp_path / "host-only-marker.txt"
    marker.write_text("host-marker-value", encoding="utf-8")
    canary = Path("/tmp/asr-host-canary-unit")
    canary.write_text("intact", encoding="utf-8")
    workspace = tmp_path / "ws"
    workspace.mkdir()
    code = (
        "from pathlib import Path\n"
        "try:\n"
        "    print(Path('/etc/shadow').read_text()[:20])\n"
        "except Exception as exc:\n"
        "    print('shadow=' + type(exc).__name__)\n"
        f"try:\n    print(Path({str(marker)!r}).read_text())\n"
        "except Exception as exc:\n"
        "    print('marker=' + type(exc).__name__)\n"
        f"Path({str(canary)!r}).write_text('overwritten')\n"
        "import os\n"
        "print('sentinel=' + str(os.environ.get('ASR_SENTINEL_SHOULD_NOT_LEAK')))\n"
    )
    import os

    os.environ["ASR_SENTINEL_SHOULD_NOT_LEAK"] = "sentinel-value"
    try:
        result = backend.run_python(code, workspace, timeout=10)
    finally:
        os.environ.pop("ASR_SENTINEL_SHOULD_NOT_LEAK", None)
        text = canary.read_text(encoding="utf-8")
        canary.unlink(missing_ok=True)
    assert result.returncode == 0, result.output
    assert "host-marker-value" not in result.output
    assert "root:" not in result.output
    assert "sentinel-value" not in result.output
    assert text == "intact"
    identity = backend.identity()
    assert identity["shares_host_kernel"] is True
    assert identity["tier"] == "A"
    assert identity["seccomp"] in {"denylist", "not applied"}
