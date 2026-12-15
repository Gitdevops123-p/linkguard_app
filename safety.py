"""Input cleaning and SSRF protection."""
import ipaddress
import socket
from urllib.parse import urlsplit


class DomainNotFound(ValueError):
    pass


def parse_link(text):
    """Return (host, parsed_url) for a link or a bare domain."""
    text = (text or "").strip()
    if not text or len(text) > 2048:
        raise ValueError("Enter a link or domain")
    if "://" not in text:
        text = "https://" + text
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".")
        if ":" not in host:  # not an IPv6 address
            host = host.encode("idna").decode()
    except (ValueError, UnicodeError):
        raise ValueError("Enter a valid web link or domain")
    if parts.scheme not in ("http", "https") or not host or " " in host:
        raise ValueError("Enter a valid web link or domain")
    return host.lower(), parts


def safe_ip(host):
    """Resolve the host and refuse anything that is not a public address."""
    try:
        results = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise DomainNotFound("Domain not found")
    # Try IPv4 first: many home networks have no working IPv6.
    results.sort(key=lambda r: r[0] != socket.AF_INET)
    ips = [r[4][0] for r in results]
    for ip in ips:
        address = ipaddress.ip_address(ip)
        if not address.is_global or address.is_multicast:
            raise ValueError("Private or internal addresses are not allowed")
    return ips[0]
