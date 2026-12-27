"""
Network utilities for MCP Security Scanner
HTTP requests, port scanning, and network operations
"""

import asyncio
import socket
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, List, Optional, Tuple
from urllib.parse import urlparse

import aiohttp
from yarl import URL

from .probe import record_answer, record_failure
from .version import __version__

USER_AGENT = f"mcp-scanner/{__version__}"
MAX_BODY_BYTES = 10 * 1024 * 1024
MAX_REDIRECTS = 3


async def check_port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """
    Check if a port is open on a host
    
    Args:
        host: Target hostname or IP
        port: Port number
        timeout: Connection timeout
    
    Returns:
        True if port is open, False otherwise
    """
    try:
        # Create connection with timeout
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
        return False


async def scan_ports(host: str, ports: List[int], timeout: float = 3.0) -> List[int]:
    """
    Scan multiple ports on a host
    
    Args:
        host: Target hostname or IP
        ports: List of ports to scan
        timeout: Connection timeout per port
    
    Returns:
        List of open ports
    """
    tasks = [check_port_open(host, port, timeout) for port in ports]
    results = await asyncio.gather(*tasks)
    
    return [port for port, is_open in zip(ports, results) if is_open]


Response = Tuple[int, str, dict]


class ResponseTooLarge(ConnectionError):
    """The server sent more than the scanner is willing to hold in memory."""


def _origin(url: URL) -> tuple:
    return url.scheme, url.host, url.port


async def read_limited(response: aiohttp.ClientResponse) -> str:
    """Read a response body, giving up once it passes MAX_BODY_BYTES."""
    body = bytearray()
    async for chunk in response.content.iter_any():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise ResponseTooLarge(f"response larger than {MAX_BODY_BYTES // 1024**2} MB")
    return body.decode(response.charset or "utf-8", errors="replace")


@asynccontextmanager
async def open_request(
    method: str,
    url: str,
    *,
    timeout: float,
    headers: Optional[dict] = None,
    verify_ssl: bool = True,
    json: Any = None,
) -> AsyncIterator[aiohttp.ClientResponse]:
    """
    Send one request and yield the response before its body is read.

    Redirects are followed only within the same origin. Going further would mean
    probing a host the user never asked us to scan, and handing it the token.
    """
    # Keep the URL exactly as given: normalising would undo traversal probes.
    current = URL(url, encoded=True)
    all_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    connector = aiohttp.TCPConnector(ssl=True if verify_ssl else False)
    try:
        async with aiohttp.ClientSession(
            connector=connector, timeout=aiohttp.ClientTimeout(total=timeout)
        ) as session:
            for _ in range(MAX_REDIRECTS + 1):
                async with session.request(
                    method, current, json=json, headers=all_headers, allow_redirects=False
                ) as response:
                    location = response.headers.get("Location")
                    # 301/302 may turn a POST into a GET, so only 307/308 keep it.
                    followable = (307, 308) if method == "POST" else (301, 302, 303, 307, 308)
                    if response.status in followable and location:
                        target = response.url.join(URL(location))
                        if _origin(target) == _origin(response.url):
                            current = target
                            continue
                    yield response
                    return
            raise ConnectionError("too many redirects")
    except asyncio.TimeoutError:
        raise TimeoutError("request timed out") from None
    except aiohttp.ClientConnectorCertificateError:
        raise ConnectionError(
            "the TLS certificate is not trusted; use --insecure to scan anyway"
        ) from None
    except aiohttp.ClientError as e:
        # The message can quote the full URL, so name only the kind of failure.
        raise ConnectionError(f"connection failed ({type(e).__name__})") from None


async def http_get(
    url: str,
    timeout: float = 30.0,
    headers: Optional[dict] = None,
    verify_ssl: bool = True,
) -> Response:
    """
    Perform an HTTP GET and return (status, body, headers).

    An event stream never ends on its own, so its body is returned empty: the
    status and headers are all a caller can use.
    """
    try:
        async with open_request(
            "GET", url, timeout=timeout, headers=headers, verify_ssl=verify_ssl
        ) as response:
            streaming = response.content_type == "text/event-stream"
            text = "" if streaming else await read_limited(response)
            result = response.status, text, dict(response.headers)
    except Exception as e:
        record_failure(e)
        raise
    record_answer()
    return result


def parse_url(url: str) -> Tuple[str, int, str]:
    """
    Parse URL into components
    
    Args:
        url: URL to parse
    
    Returns:
        Tuple of (host, port, path)
    """
    parsed = urlparse(url)
    
    host = parsed.hostname or "localhost"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    
    return host, port, path


def is_valid_ip(ip: str) -> bool:
    """
    Check if string is a valid IP address
    
    Args:
        ip: IP address string
    
    Returns:
        True if valid IP, False otherwise
    """
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False


def resolve_hostname(hostname: str) -> Optional[str]:
    """
    Resolve hostname to IP address
    
    Args:
        hostname: Hostname to resolve
    
    Returns:
        IP address or None if resolution fails
    """
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None
