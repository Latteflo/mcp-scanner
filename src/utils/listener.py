"""
A small web server on this machine that notices when a tool fetches from it.

Some tools fetch an address and show nothing of it. If the scanned server runs on
this machine, a request to a loopback address that only we know proves the fetch.
"""

import asyncio
import ipaddress
import secrets
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Optional

_LATE_S = 0.5


class Listener:
    def __init__(self) -> None:
        self._path = f"/{secrets.token_hex(8)}"
        #: Sent as the page, and nowhere in the address, so that seeing it proves the read.
        self.proof = secrets.token_hex(12)
        self.url = ""
        self._asked = asyncio.Event()

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            known = head.split(b" ")[1:2] == [self._path.encode()]
            if known:
                self._asked.set()
            body = self.proof if known else ""
            writer.write(
                f"HTTP/1.1 {'200 OK' if known else '404 Not Found'}\r\nContent-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n{body}".encode()
            )
            await writer.drain()
        except (OSError, EOFError, ValueError, asyncio.TimeoutError):
            pass
        finally:
            writer.close()

    async def was_asked(self) -> bool:
        """Whether anyone fetched our address, allowing a moment for late requests."""
        try:
            await asyncio.wait_for(self._asked.wait(), _LATE_S)
        except asyncio.TimeoutError:
            return False
        return True


def _on_this_machine(server: Any) -> bool:
    if server.command or server.host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(server.host).is_loopback
    except ValueError:
        return False


@asynccontextmanager
async def listening(server: Any) -> AsyncIterator[Optional[Listener]]:
    """
    Yield a listener that ``server`` may be able to reach, or None if it is elsewhere.

    That nobody asks proves nothing: a server in a container has its own loopback.
    """
    if not _on_this_machine(server):
        yield None
        return
    listener = Listener()
    web = await asyncio.start_server(listener._serve, "127.0.0.1", 0)
    listener.url = f"http://127.0.0.1:{web.sockets[0].getsockname()[1]}{listener._path}"
    try:
        yield listener
    finally:
        web.close()
