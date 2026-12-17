"""SSRF protection for user-supplied URLs (CodeQL: full server-side request forgery).

Validates that a URL is safe to fetch server-side: scheme allowlist, hostname
resolution with rejection of private/loopback/link-local/reserved IPs, and an
optional domain allowlist from settings.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

ALLOWED_SCHEMES = {"http", "https"}


class UnsafeUrlError(ValueError):
    """Raised when a URL fails SSRF validation."""


def _is_safe_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _entry_host(entry: str) -> str:
    """Return the hostname of an allowlist entry (bare domains pass through)."""
    return urlparse(entry).hostname or entry


def validate_fetch_url(url: str, allowlist: list[str] | None = None) -> str:
    """Validate that *url* is safe to fetch from the server.

    Checks:
    - scheme is http or https
    - hostname resolves to at least one public IP and no private/reserved IP
    - if *allowlist* is non-empty, the hostname (or a parent domain) is in it

    Returns the original URL string on success, raises UnsafeUrlError otherwise.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise UnsafeUrlError(f"scheme '{parsed.scheme}' not allowed (http/https only)")
    hostname = parsed.hostname
    if not hostname:
        raise UnsafeUrlError("URL has no hostname")

    if allowlist:
        allowed = any(
            hostname == _entry_host(entry)
            or hostname.endswith("." + _entry_host(entry))
            for entry in allowlist
        )
        if not allowed:
            raise UnsafeUrlError(f"host '{hostname}' not in allowlist")

    default_port = 443 if parsed.scheme == "https" else 80
    try:
        addr_infos = socket.getaddrinfo(
            hostname, parsed.port or default_port, proto=socket.IPPROTO_TCP
        )
    except socket.gaierror as exc:
        raise UnsafeUrlError(f"cannot resolve host '{hostname}'") from exc

    for info in addr_infos:
        sockaddr = info[4]
        ip_str = sockaddr[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            raise UnsafeUrlError(f"resolved address '{ip_str}' is not a valid IP") from None
        if not _is_safe_ip(ip):
            raise UnsafeUrlError(f"host '{hostname}' resolves to a non-public address ({ip})")

    return url


def resolve_fetch_url(url: str, allowlist: list[str] | None = None) -> str:
    """Return the server-controlled allowlisted URL to fetch instead of *url*.

    Runs the full validate_fetch_url checks (scheme, DNS, public IPs, allowlist
    host) as defense-in-depth, then requires *url* to be an exact match of a
    configured allowlist entry and returns that entry so the HTTP client only
    ever sees a server-configured string (no user-tainted data at the sink).
    """
    validate_fetch_url(url, allowlist)
    allowed = tuple(allowlist or ())
    for entry in allowed:
        if entry == url:
            return entry
    if not allowed:
        raise UnsafeUrlError(
            "URL ingestion is disabled: sbom_url_allowlist is empty"
        )
    raise UnsafeUrlError(
        "URL is not in the allowlist (exact full-URL match required)"
    )
