"""Workspace path checks and URL host parsing."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from urllib.parse import urlparse

# Cloud instance metadata endpoints. Always denied, even when allowlisted.
METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.internal",
        "metadata.azure.com",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
        "metadata.tencentyun.com",
        "metadata.platformequinix.com",
    }
)
METADATA_HOST_SUFFIXES = (
    ".metadata.google.internal",
    ".metadata.azure.com",
    ".metadata.internal",
)
METADATA_IPS = frozenset(
    ipaddress.ip_address(text)
    for text in (
        "169.254.169.254",  # AWS, Azure, GCP, OCI, DigitalOcean, OpenStack
        "169.254.170.2",  # AWS ECS task metadata
        "169.254.170.23",  # AWS EKS pod identity agent
        "fd00:ec2::254",  # AWS IMDS over IPv6
        "fd00:ec2::23",  # AWS EKS pod identity agent over IPv6
        "100.100.100.200",  # Alibaba Cloud
        "192.0.0.192",  # Oracle Cloud classic
    )
)

_NUMERIC_HOST = re.compile(r"[0-9a-fA-FxX.]+")


def ip_literal(host: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return the address a host string denotes, including shorthand IPv4 such as 2852039166 or 0xa9fea9fe."""
    if not host:
        return None
    text = host.strip("[]")
    try:
        address = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        address = None
        if _NUMERIC_HOST.fullmatch(text) and any(ch.isdigit() for ch in text):
            try:
                address = ipaddress.IPv4Address(socket.inet_aton(text))
            except OSError:
                address = None
    if isinstance(address, ipaddress.IPv6Address):
        embedded = address.ipv4_mapped or address.sixtofour
        if embedded is None and address.teredo is not None:
            embedded = address.teredo[1]
        if embedded is not None:
            return embedded
    return address


def is_metadata_host(host: str | None) -> bool:
    if not host:
        return False
    name = host.lower().rstrip(".")
    if name in METADATA_HOSTS or name.endswith(METADATA_HOST_SUFFIXES):
        return True
    return ip_literal(name) in METADATA_IPS


def is_blocked_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for any address that is not public unicast: loopback, private, link-local, CGNAT, multicast, reserved."""
    if isinstance(address, ipaddress.IPv6Address):
        embedded = address.ipv4_mapped or address.sixtofour
        if embedded is None and address.teredo is not None:
            embedded = address.teredo[1]
        if embedded is not None and is_blocked_address(embedded):
            return True
    return bool(
        address in METADATA_IPS
        or address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or not address.is_global
    )


def is_blocked_ip_literal(host: str | None) -> bool:
    address = ip_literal(host)
    return address is not None and is_blocked_address(address)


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
    """Return scheme, hostname, and whether the URL carries userinfo, is metadata, or is a non-public IP literal."""
    parsed = urlparse(str(url))
    host = parsed.hostname.lower().rstrip(".") if parsed.hostname else None
    risky = bool(parsed.username or parsed.password)
    if is_metadata_host(host) or is_blocked_ip_literal(host):
        risky = True
    return parsed.scheme.lower(), host, risky
