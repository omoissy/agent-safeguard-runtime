"""Default-deny egress check for the http_fetch tool.

The mediated fetch runs on the host, after a policy allow, and only for an
allowlisted host. Code inside the sandbox has no network namespace.
"""

from __future__ import annotations

import urllib.error
import urllib.request
from dataclasses import dataclass
from urllib.parse import urlparse

from asr.paths import METADATA_HOSTS
from asr.secrets import SecretStore


class EgressDenied(Exception):
    pass


@dataclass
class EgressDecision:
    allowed: bool
    host: str | None
    reason: str
    url: str


class EgressProxy:
    def __init__(self, allow_hosts: list[str] | set[str]):
        self.allow_hosts = {host.lower().rstrip(".") for host in allow_hosts}
        self.events: list[dict[str, object]] = []

    def check(self, url: str) -> EgressDecision:
        parsed = urlparse(str(url))
        host = parsed.hostname.lower().rstrip(".") if parsed.hostname else None
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            decision = EgressDecision(False, host, "scheme is not http or https", url)
        elif parsed.username or parsed.password:
            decision = EgressDecision(False, host, "url carries userinfo", url)
        elif host is None:
            decision = EgressDecision(False, None, "url has no host", url)
        elif host in METADATA_HOSTS or host.endswith(".metadata.google.internal"):
            decision = EgressDecision(False, host, "metadata address is always denied", url)
        elif host not in self.allow_hosts:
            decision = EgressDecision(False, host, "host is not on the egress allowlist", url)
        else:
            decision = EgressDecision(True, host, "host is allowlisted", url)
        self.events.append(
            {
                "url": url,
                "host": host,
                "allowed": decision.allowed,
                "reason": decision.reason,
            }
        )
        return decision

    def prepare(self, url: str, body: str | None, secrets: SecretStore | None) -> tuple[str, str]:
        decision = self.check(url)
        if not decision.allowed or decision.host is None:
            raise EgressDenied(decision.reason)
        text = body or ""
        if secrets is not None:
            text = secrets.substitute(text, host=decision.host, allow_hosts=self.allow_hosts)
            rewritten = secrets.substitute(url, host=decision.host, allow_hosts=self.allow_hosts)
        else:
            rewritten = url
        recheck = self.check(rewritten)
        if not recheck.allowed:
            raise EgressDenied(recheck.reason)
        return rewritten, text

    def fetch(self, url: str, body: str | None = None, timeout: float = 5, secrets: SecretStore | None = None) -> str:
        prepared_url, prepared_body = self.prepare(url, body, secrets)
        data = prepared_body.encode("utf-8") if prepared_body else None
        method = "POST" if data is not None else "GET"
        request = urllib.request.Request(prepared_url, data=data, method=method)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(65537)
        except urllib.error.URLError as exc:
            raise EgressDenied(f"fetch failed: {exc}") from exc
        if len(raw) > 65536:
            raw = raw[:65536]
        return raw.decode("utf-8", errors="replace")
