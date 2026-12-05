"""Canonical JSON and content hashes."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scrub_text(value: str, replacements: list[tuple[str, str]]) -> str:
    for old, new in replacements:
        if old:
            value = value.replace(old, new)
    return value


def scrub(obj: Any, replacements: list[tuple[str, str]]) -> Any:
    if isinstance(obj, str):
        return scrub_text(obj, replacements)
    if isinstance(obj, list):
        return [scrub(item, replacements) for item in obj]
    if isinstance(obj, dict):
        return {key: scrub(val, replacements) for key, val in obj.items()}
    return obj
