import ipaddress
import socket
from urllib.parse import urlparse
import httpx


def validate_http_destination(url: str, allowed_hosts: set[str]) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise PermissionError("Only HTTPS destinations are permitted")
    host = parsed.hostname
    if not host or host not in allowed_hosts:
        raise PermissionError(f"Host not in allowlist: {host}")
    for info in socket.getaddrinfo(host, None):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            raise PermissionError(f"SSRF blocked: {host} resolved to {ip}")
    return url


async def execute_safe_http_get(url: str, allowed_hosts: set[str], timeout: float = 5.0) -> dict:
    validate_http_destination(url, allowed_hosts)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
        resp = await client.get(url)
        return {"status_code": resp.status_code, "body": resp.text[:4096]}
