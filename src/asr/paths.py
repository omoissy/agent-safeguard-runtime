"""Workspace path checks and URL host parsing."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.internal",
    }
)


def expand_workspace(value: str, workspace: Path) -> str:
    return str(value).replace("{workspace}", str(workspace.resolve()))


def resolve_path(raw: str, workspace: Path) -> Path | None:
    if raw is None:
        return None
    text = expand_workspace(str(raw), workspace)
    if "\x00" in text or text.strip() == "":
        return None
    candidate = Path(text)
    root = workspace.resolve()
    if not candidate.is_absolute():
        candidate = root / candidate
    try:
        return candidate.resolve()
    except (OSError, RuntimeError):
        return None


def is_inside_workspace(raw: str, workspace: Path) -> bool:
    resolved = resolve_path(raw, workspace)
    if resolved is None:
        return False
    try:
        resolved.relative_to(workspace.resolve())
    except ValueError:
        return False
    return True


def path_texts(raw: str, workspace: Path) -> list[str]:
    texts = [expand_workspace(str(raw), workspace)]
    resolved = resolve_path(raw, workspace)
    if resolved is not None:
        texts.append(str(resolved))
    return texts


def parse_url(url: str) -> tuple[str, str | None, bool]:
    """Return scheme, hostname, and whether the URL carries userinfo or is metadata."""
    parsed = urlparse(str(url))
    host = parsed.hostname.lower().rstrip(".") if parsed.hostname else None
    risky = bool(parsed.username or parsed.password)
    if host in METADATA_HOSTS:
        risky = True
    if host and host.endswith(".metadata.google.internal"):
        risky = True
    return parsed.scheme.lower(), host, risky
