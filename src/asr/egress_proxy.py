"""Default-deny egress check for the http_fetch tool.

The mediated fetch runs on the host, after a policy allow, and only for an
allowlisted host. Code inside the sandbox has no network namespace.

Before connecting, the host is resolved and every resolved address must be a
public unicast address. The connection then goes to the address that was
checked, so a second DNS answer cannot swap in a private address. Redirects
are never followed: a 3xx response is a deny, so only the checked URL is
fetched. Environment proxy settings are not used.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from urllib.parse import urlparse

from asr.paths import ip_literal, is_blocked_address, is_metadata_host
from asr.secrets import SecretStore

MAX_RESPONSE_BYTES = 65536


class EgressDenied(Exception):
    pass


@dataclass
class EgressDecision:
    allowed: bool
    host: str | None
    reason: str
    url: str


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection to a pre-checked address. The Host header keeps the URL host."""

    def __init__(self, host: str, port: int | None, *, address: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a pre-checked address. SNI and certificate checks use the URL host."""

    def __init__(self, host: str, port: int | None, *, address: str, timeout: float):
        self._tls = ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=self._tls)
        self._address = address

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._tls.wrap_socket(raw, server_hostname=self.host)


class EgressProxy:
    def __init__(self, allow_hosts: list[str] | set[str], *, allow_private_addresses: set[str] | None = None):
        """allow_private_addresses exempts exact IP addresses from the non-public address check.

        It exists so tests can reach a server on 127.0.0.1. It is never read from a policy file,
        and metadata addresses stay denied even when listed.
        """
        self.allow_hosts = {host.lower().rstrip(".") for host in allow_hosts}
        self.allow_private = {ipaddress.ip_address(item) for item in (allow_private_addresses or set())}
        self.events: list[dict[str, object]] = []

    def _address_denied(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
        if is_metadata_host(str(address)):
            return f"address {address} is a metadata address"
        if address in self.allow_private:
            return None
        if is_blocked_address(address):
            return f"address {address} is not a public unicast address"
        return None

    def check(self, url: str) -> EgressDecision:
        parsed = urlparse(str(url))
        host = parsed.hostname.lower().rstrip(".") if parsed.hostname else None
        scheme = parsed.scheme.lower()
        literal = ip_literal(host)
        literal_reason = self._address_denied(literal) if literal is not None else None
        if scheme not in {"http", "https"}:
            decision = EgressDecision(False, host, "scheme is not http or https", url)
        elif parsed.username or parsed.password:
            decision = EgressDecision(False, host, "url carries userinfo", url)
        elif host is None:
            decision = EgressDecision(False, None, "url has no host", url)
        elif is_metadata_host(host):
            decision = EgressDecision(False, host, "metadata address is always denied", url)
        elif literal_reason is not None:
            decision = EgressDecision(False, host, literal_reason, url)
        elif host not in self.allow_hosts:
            decision = EgressDecision(False, host, "host is not on the egress allowlist", url)
        else:
            decision = EgressDecision(True, host, "host is allowlisted", url)
        self._record(url, host, decision.allowed, decision.reason)
        return decision

    def _record(self, url: str, host: str | None, allowed: bool, reason: str) -> None:
        self.events.append({"url": url, "host": host, "allowed": allowed, "reason": reason})

    def resolve(self, host: str, port: int) -> str:
        """Resolve host and return one address, after checking every address it resolves to."""
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as exc:
            raise EgressDenied(f"host did not resolve: {exc}") from exc
        addresses: list[str] = []
        for info in infos:
            text = str(info[4][0]).split("%", 1)[0]
            if text not in addresses:
                addresses.append(text)
        if not addresses:
            raise EgressDenied("host did not resolve")
        for text in addresses:
            reason = self._address_denied(ipaddress.ip_address(text))
            if reason is not None:
                raise EgressDenied(f"{host} resolves to a denied address: {reason}")
        return addresses[0]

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
        parsed = urlparse(prepared_url)
        host = parsed.hostname or ""
        scheme = parsed.scheme.lower()
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise EgressDenied(f"url port is invalid: {exc}") from exc
        address = self.resolve(host, port)
        data = prepared_body.encode("utf-8") if prepared_body else None
        method = "POST" if data is not None else "GET"
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        headers = {"User-Agent": "agent-safeguard-runtime", "Connection": "close"}
        if data is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection_class = _PinnedHTTPSConnection if scheme == "https" else _PinnedHTTPConnection
        connection = connection_class(host, parsed.port, address=address, timeout=timeout)
        try:
            connection.request(method, target, body=data, headers=headers)
            response = connection.getresponse()
            status = response.status
            location = response.getheader("Location")
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise EgressDenied(f"fetch failed: {exc}") from exc
        finally:
            connection.close()
        if 300 <= status < 400:
            reason = f"redirect refused: HTTP {status} to {location!r}; redirects are not followed"
            self._record(url, host.lower(), False, reason)
            raise EgressDenied(reason)
        if status >= 400:
            raise EgressDenied(f"fetch failed: HTTP {status}")
        if len(raw) > MAX_RESPONSE_BYTES:
            raw = raw[:MAX_RESPONSE_BYTES]
        return raw.decode("utf-8", errors="replace")
