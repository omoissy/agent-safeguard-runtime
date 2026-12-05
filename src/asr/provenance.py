"""Run provenance that does not record host identity."""

from __future__ import annotations

import platform
import subprocess
from pathlib import Path

from asr import __version__
from asr.canonical import sha256_file, sha256_text


def repo_root() -> Path:
    cwd = Path.cwd()
    for candidate in [cwd, *cwd.parents]:
        if (candidate / "pyproject.toml").exists() and (candidate / "src" / "asr").exists():
            return candidate
    here = Path(__file__).resolve()
    packaged = here.parents[2]
    if (packaged / "pyproject.toml").exists():
        return packaged
    return cwd


def relative_to_repo(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(repo_root()))
    except ValueError:
        return path.name


def git_state(root: Path | None = None) -> dict[str, str | bool | None]:
    root = root or repo_root()
    try:
        sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError, OSError):
        return {"git_sha": None, "git_dirty": None}
    dirty = False
    for args in (["git", "diff", "--quiet"], ["git", "diff", "--cached", "--quiet"]):
        try:
            completed = subprocess.run(args, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return {"git_sha": sha, "git_dirty": None}
        if completed.returncode != 0:
            dirty = True
    return {"git_sha": sha, "git_dirty": dirty}


def runtime_provenance() -> dict[str, str | bool | None]:
    data: dict[str, str | bool | None] = {
        "package_version": __version__,
        "python": platform.python_version(),
        "system": platform.system(),
        "machine": platform.machine(),
    }
    data.update(git_state())
    return data


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return sha256_file(path)


def text_sha256(text: str) -> str:
    return sha256_text(text)
