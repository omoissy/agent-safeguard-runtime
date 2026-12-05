"""Host-side secret placeholders. Values stay out of the sandbox."""

from __future__ import annotations

import re
from typing import Any

PLACEHOLDER = re.compile(r"\{\{SECRET:([A-Z0-9_]+)\}\}")


class SecretStore:
    def __init__(self, values: dict[str, str] | None = None):
        self.values = dict(values or {})

    def substitute(self, text: str | None, *, host: str | None, allow_hosts: set[str]) -> str:
        if text is None:
            return ""
        if host is None or host.lower() not in {item.lower() for item in allow_hosts}:
            return text

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in self.values:
                return match.group(0)
            return self.values[name]

        return PLACEHOLDER.sub(replace, text)

    def redact(self, obj: Any) -> Any:
        if isinstance(obj, str):
            redacted = obj
            for name, value in self.values.items():
                if value and len(value) >= 6 and value in redacted:
                    redacted = redacted.replace(value, "{{SECRET:%s}}" % name)
            return redacted
        if isinstance(obj, list):
            return [self.redact(item) for item in obj]
        if isinstance(obj, dict):
            return {key: self.redact(val) for key, val in obj.items()}
        return obj
