"""
MCP transport: the one way checks talk to a server.

Three generations of MCP are in use, and a scanner meets all of them:

  2026-07-28        Stateless. Every request carries its version and client info.
  up to 2025-11-25  Streamable HTTP. An ``initialize`` handshake, often a session.
  2024-11-05        HTTP+SSE. Requests are POSTed, answers arrive on a GET stream.

Servers started as a local command speak the first two over stdio (utils.stdio).

``negotiate`` finds out which one a server speaks. ``mcp_post`` sends one JSON-RPC
request accordingly and returns the HTTP status, the JSON-RPC reply as text and the
response headers. Payloads are sent as given, so checks can send malformed ones.
"""

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Dict, Optional, Sequence
from urllib.parse import urljoin, urlsplit

import aiohttp

from .network import MAX_BODY_BYTES, Response, ResponseTooLarge, open_request, read_limited
from .probe import record_answer, record_failure, record_withheld
from .safety import may_call
from .stdio import StdioProcess
from .version import __version__

STATELESS_VERSION = "2026-07-28"
SESSION_VERSION = "2025-11-25"
CLIENT_INFO = {"name": "mcp-scanner", "version": __version__}
MAX_RETRY_WAIT = 5.0
# Starting a server may include downloading it, as with npx and uvx.
STARTUP_TIMEOUT = 60.0
_PROBE_TIMEOUT = 10.0

_ACCEPT = {"Accept": "application/json, text/event-stream"}
_HANDSHAKE_ID = "mcp-scanner-handshake"
_META = "io.modelcontextprotocol/"


class ToolCallWithheld(Exception):
    """The call could change something and the user did not pass --active."""


@dataclass
class Session:
    """How to address a server once negotiation succeeded."""

    transport: str
    version: str
    capabilities: Dict[str, Any] = field(default_factory=dict)
    server_info: Dict[str, Any] = field(default_factory=dict)
    session_id: Optional[str] = None
    process: Optional[StdioProcess] = None

    @property
    def stateless(self) -> bool:
        return self.version == STATELESS_VERSION


@dataclass
class Negotiation:
    """Outcome of a handshake. Without a session, the rest says what went wrong."""

    session: Optional[Session] = None
    status: int = 0
    text: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def denied(self) -> bool:
        return self.session is None and self.status in (401, 403)


def parse_reply(text: str) -> dict:
    """Decode a JSON-RPC reply; anything else becomes an empty dict."""
    try:
        reply = json.loads(text)
    except ValueError:
        return {}
    return reply if isinstance(reply, dict) else {}


def call_failed(status: int, text: str) -> bool:
    """Whether a reply to tools/call says that the call failed."""
    reply = parse_reply(text)
    result = reply.get("result")
    return (
        status >= 400
        or "error" in reply
        or (isinstance(result, dict) and bool(result.get("isError")))
    )


def public_url(url: str) -> str:
    """The part of a URL that is safe to show: no credentials, query or fragment."""
    scheme, separator, rest = url.partition("://")
    if not separator:
        scheme, rest = "", url
    rest = re.split(r"[?#]", rest, maxsplit=1)[0]
    authority, slash, path = rest.partition("/")
    return scheme + separator + authority.rpartition("@")[2] + slash + path


def header(headers: Dict[str, str], name: str) -> str:
    """Case-insensitive header lookup."""
    return next((v for k, v in headers.items() if k.lower() == name.lower()), "")


# ── Event streams ─────────────────────────────────────────────────────────────


async def _events(response: aiohttp.ClientResponse) -> AsyncIterator[tuple[str, str]]:
    """Yield (event, data) pairs from a text/event-stream response."""
    pending = b""
    received = 0
    event, data = "message", []
    async for chunk in response.content.iter_any():
        received += len(chunk)
        if received > MAX_BODY_BYTES:
            raise ResponseTooLarge(f"event stream larger than {MAX_BODY_BYTES // 1024**2} MB")
        pending += chunk
        *lines, pending = pending.split(b"\n")
        for raw in lines:
            line = raw.rstrip(b"\r").decode("utf-8", errors="replace")
            if not line:
                if data:
                    yield event, "\n".join(data)
                event, data = "message", []
                continue
            name, _, value = line.partition(":")
            value = value.removeprefix(" ")
            if name == "event":
                event = value
            elif name == "data":
                data.append(value)


def _answers(data: str, request_id: Any) -> bool:
    """True for the reply to our request, not a notification or server request."""
    message = parse_reply(data)
    if "method" in message or not ("result" in message or "error" in message):
        return False
    return message.get("id") in (request_id, None)


async def _wait_for_reply(events: AsyncIterator[tuple[str, str]], request_id: Any) -> str:
    async for _, data in events:
        if _answers(data, request_id):
            return data
    raise ConnectionError("event stream ended without a reply")


# ── Streamable HTTP ───────────────────────────────────────────────────────────


async def _post(
    endpoint: str, payload: dict, headers: dict, verify_ssl: bool, timeout: float
) -> Response:
    async with open_request(
        "POST", endpoint, timeout=timeout, headers=headers, verify_ssl=verify_ssl, json=payload
    ) as response:
        if response.content_type == "text/event-stream" and "id" in payload:
            text = await _wait_for_reply(_events(response), payload["id"])
        else:
            text = await read_limited(response)
        return response.status, text, dict(response.headers)


def _stateless_request(payload: dict) -> tuple[dict, dict]:
    """Add the metadata that 2026-07-28 requires in the body and the headers."""
    params = payload.get("params")
    headers = {"MCP-Protocol-Version": STATELESS_VERSION}
    if isinstance(payload.get("method"), str):
        headers["Mcp-Method"] = payload["method"]
    if params is None and "params" not in payload:
        params = {}
    if isinstance(params, dict):
        name = params.get("name") or params.get("uri")
        if isinstance(name, str) and name.isascii() and name.isprintable():
            headers["Mcp-Name"] = name
        meta = {
            _META + "protocolVersion": STATELESS_VERSION,
            _META + "clientCapabilities": {},
            _META + "clientInfo": CLIENT_INFO,
            **(params.get("_meta") or {}),
        }
        payload = {**payload, "params": {**params, "_meta": meta}}
    return payload, headers


def initialize_request(version: str = SESSION_VERSION, request_id: Any = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "initialize",
        "params": {"protocolVersion": version, "capabilities": {}, "clientInfo": CLIENT_INFO},
    }


# ── HTTP+SSE ──────────────────────────────────────────────────────────────────


async def _sse_exchange(
    endpoint: str, payload: dict, headers: dict, verify_ssl: bool, timeout: float
) -> Response:
    """
    Send one request over the HTTP+SSE transport.

    Each call opens its own stream and does its own handshake. That costs a few
    round trips, but leaves no background stream that has to be kept alive.
    """

    async def exchange() -> Response:
        async with open_request(
            "GET",
            endpoint,
            timeout=timeout,
            headers={**headers, "Accept": "text/event-stream"},
            verify_ssl=verify_ssl,
        ) as stream:
            stream_headers = dict(stream.headers)
            if stream.status != 200 or stream.content_type != "text/event-stream":
                return stream.status, await read_limited(stream), stream_headers

            events = _events(stream)
            kind, data = await anext(events, ("", ""))
            if kind != "endpoint":
                raise ConnectionError("event stream did not announce an endpoint")
            message_url = urljoin(endpoint, data)
            if urlsplit(message_url)[:2] != urlsplit(endpoint)[:2]:
                raise ConnectionError("event stream announced an endpoint on another host")

            async def send(message: dict) -> Optional[Response]:
                """POST a message; return the response only if it was refused."""
                status, text, reply_headers = await _post(
                    message_url, message, headers, verify_ssl, timeout
                )
                return (status, text, reply_headers) if status >= 400 else None

            if payload.get("method") != "initialize":
                if refused := await send(initialize_request("2024-11-05", _HANDSHAKE_ID)):
                    return refused
                await _wait_for_reply(events, _HANDSHAKE_ID)
                await send({"jsonrpc": "2.0", "method": "notifications/initialized"})

            if refused := await send(payload):
                return refused
            return 200, await _wait_for_reply(events, payload.get("id")), stream_headers

    try:
        return await asyncio.wait_for(exchange(), timeout)
    except asyncio.TimeoutError:
        raise TimeoutError("request timed out") from None


# ── Negotiation ───────────────────────────────────────────────────────────────


async def _negotiate_stateless(endpoint, headers, verify_ssl, timeout) -> Negotiation:
    payload, extra = _stateless_request({"jsonrpc": "2.0", "id": 1, "method": "server/discover"})
    status, text, reply_headers = await _post(
        endpoint, payload, {**_ACCEPT, **extra, **headers}, verify_ssl, timeout
    )
    return Negotiation(
        _session_from_discover("streamable-http", text), status, text, reply_headers
    )


def _session_from_discover(transport: str, text: str) -> Optional[Session]:
    result = parse_reply(text).get("result")
    if not isinstance(result, dict):
        return None
    if STATELESS_VERSION not in (result.get("supportedVersions") or []):
        return None
    info = (result.get("_meta") or {}).get(_META + "serverInfo") or result.get("serverInfo")
    return Session(transport, STATELESS_VERSION, result.get("capabilities") or {}, info or {})


def _session_from_initialize(transport: str, text: str, session_id: str = "") -> Optional[Session]:
    result = parse_reply(text).get("result")
    if not isinstance(result, dict) or not isinstance(result.get("protocolVersion"), str):
        return None
    return Session(
        transport,
        result["protocolVersion"],
        result.get("capabilities") or {},
        result.get("serverInfo") or {},
        session_id or None,
    )


async def _negotiate_session(endpoint, headers, verify_ssl, timeout) -> Negotiation:
    status, text, reply_headers = await _post(
        endpoint, initialize_request(), {**_ACCEPT, **headers}, verify_ssl, timeout
    )
    session = _session_from_initialize(
        "streamable-http", text, header(reply_headers, "mcp-session-id")
    )
    if session:
        note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        try:
            await _post(
                endpoint, note, {**_session_headers(session), **headers}, verify_ssl, timeout
            )
        except (ConnectionError, TimeoutError):
            pass  # Some servers mishandle the notification but work without it.
    return Negotiation(session, status, text, reply_headers)


async def _negotiate_sse(endpoint, headers, verify_ssl, timeout) -> Negotiation:
    status, text, reply_headers = await _sse_exchange(
        endpoint, initialize_request("2024-11-05"), headers, verify_ssl, timeout
    )
    return Negotiation(_session_from_initialize("sse", text), status, text, reply_headers)


async def negotiate(
    endpoint: str,
    headers: Optional[dict] = None,
    verify_ssl: bool = True,
    timeout: float = 10.0,
) -> Negotiation:
    """Find out how to talk to an endpoint, newest protocol first."""
    steps = [_negotiate_stateless, _negotiate_session, _negotiate_sse]
    if urlsplit(endpoint).path.rstrip("/").endswith("/sse"):
        steps = [_negotiate_sse, _negotiate_stateless, _negotiate_session]

    outcome = Negotiation(error="no answer")
    for step in steps:
        try:
            attempt = await step(endpoint, headers or {}, verify_ssl, timeout)
        except (ConnectionError, TimeoutError) as e:
            if not outcome.status:
                outcome.error = str(e)
            continue
        if attempt.session or attempt.status == 401:
            return attempt
        # Keep the most telling refusal: a 403 beats a 404 from a later attempt.
        if not outcome.denied:
            attempt.error = f"HTTP {attempt.status}, but not an MCP reply"
            outcome = attempt
    return outcome


# ── stdio ─────────────────────────────────────────────────────────────────────


async def negotiate_stdio(command: Sequence[str], env: Dict[str, str]) -> Negotiation:
    """
    Start a server and find out how to talk to it, newest protocol first.

    As the specification asks, anything but a proper answer to server/discover
    means an older server that wants a handshake.
    """
    discover, _ = _stateless_request({"jsonrpc": "2.0", "id": 1, "method": "server/discover"})
    process = None
    try:
        process = await StdioProcess.start(command, env)
        silent = False
        try:
            text = await process.request(discover, _PROBE_TIMEOUT, patient=True)
            session = _session_from_discover("stdio", text)
        except TimeoutError:
            # Either still starting, or an older server that ignores the question.
            silent, session = True, None
        except ConnectionError:
            # Some servers quit over it. One that never works fails again below.
            session = None
            await process.close()
            process = await StdioProcess.start(command, env)

        if session is None:
            text = await process.request(initialize_request(), STARTUP_TIMEOUT)
            session = _session_from_initialize("stdio", text)
            if session:
                await process.notify("notifications/initialized")
            elif silent:
                text = await process.request(discover, _PROBE_TIMEOUT)
                session = _session_from_discover("stdio", text)
        if session:
            session.process = process
            return Negotiation(session)
        error = "the program answered, but not as an MCP server"
    except TimeoutError:
        error = "the program does not answer as an MCP server"
    except ConnectionError as e:
        error = str(e)
        if process and (words := await process.last_words()):
            error += f": {words}"
    except BaseException:
        if process:
            await process.close()
        raise
    if process:
        await process.close()
    return Negotiation(error=error)


async def _stdio_exchange(server: Any, payload: dict, timeout: float) -> Response:
    if payload.get("method") == "initialize":
        # As over HTTP, a handshake must not touch the session in use.
        process = await StdioProcess.start(server.command, server.command_env)
        try:
            return 200, await process.request(payload, max(timeout, _PROBE_TIMEOUT)), {}
        finally:
            await process.close()

    session = server._session
    if session is None or not session.process.usable:
        await close(server)
        attempt = await negotiate_stdio(server.command, server.command_env)
        if attempt.session is None:
            raise ConnectionError(attempt.error)
        session = server._session = attempt.session
    if session.stateless:
        payload, _ = _stateless_request(payload)
    return 200, await session.process.request(payload, timeout), {}


async def close(server: Any) -> None:
    """End a scan. Stops the server if the scan started it."""
    session, server._session = server._session, None
    if session and session.process:
        await session.process.close()


# ── The entry point for checks ────────────────────────────────────────────────


def _session_headers(session: Session) -> dict:
    headers = dict(_ACCEPT)
    if session.session_id:
        headers["Mcp-Session-Id"] = session.session_id
    # Versions before 2025-06-18 did not know this header.
    if session.version >= "2025-06-18":
        headers["MCP-Protocol-Version"] = session.version
    return headers


async def _send(server: Any, session: Session, payload: dict, auth: dict, timeout: float) -> Response:
    if session.transport == "sse":
        return await _sse_exchange(server.endpoint, payload, auth, server.verify_ssl, timeout)
    if payload.get("method") == "initialize":
        # A handshake of its own: it must not touch the session in use.
        return await _post(server.endpoint, payload, {**_ACCEPT, **auth}, server.verify_ssl, timeout)
    if session.stateless:
        payload, extra = _stateless_request(payload)
        headers = {**_ACCEPT, **extra, **auth}
    else:
        headers = {**_session_headers(session), **auth}
    return await _post(server.endpoint, payload, headers, server.verify_ssl, timeout)


def _retry_after(headers: dict) -> float:
    try:
        return min(max(float(header(headers, "retry-after")), 0.0), MAX_RETRY_WAIT)
    except ValueError:
        return 1.0


async def _exchange(server: Any, payload: dict, auth: dict, own: bool, timeout: float) -> Response:
    if server.command:
        return await _stdio_exchange(server, payload, timeout)

    session = server._session if own else None
    if session is None:
        # A session belongs to the credentials that opened it, so a request with
        # other credentials needs a handshake of its own.
        attempt = await negotiate(server.endpoint, auth, server.verify_ssl, timeout)
        if attempt.session is None:
            if not attempt.status:
                raise ConnectionError(attempt.error)
            return attempt.status, attempt.text, attempt.headers
        session = attempt.session
        if own:
            server._session = session

    response = await _send(server, session, payload, auth, timeout)
    if response[0] == 404 and own and session.session_id:
        # The specification's signal that a session expired. Open a new one, once.
        renewed = await negotiate(server.endpoint, auth, server.verify_ssl, timeout)
        if renewed.session:
            server._session = renewed.session
            response = await _send(server, renewed.session, payload, auth, timeout)
    return response


async def mcp_post(
    server: Any,
    payload: dict,
    timeout: float = 30.0,
    headers: Optional[dict] = None,
    authenticate: bool = True,
    retry_rate_limit: bool = True,
) -> Response:
    """
    Send one JSON-RPC request to an MCP server and return (status, reply, headers).

    ``headers`` replace the user's credentials, which is how checks try forged
    tokens. ``authenticate=False`` sends no credentials at all. Raises
    ToolCallWithheld instead of calling a tool the user did not allow; every check
    goes through here, so none can bypass it.
    """
    if payload.get("method") == "tools/call":
        tool = (payload.get("params") or {}).get("name")
        if isinstance(tool, str) and not may_call(server, tool):
            record_withheld(tool)
            raise ToolCallWithheld(tool)

    own = authenticate and not headers
    auth = dict(headers or {})
    if own and server.auth_token:
        auth["Authorization"] = f"Bearer {server.auth_token}"

    try:
        response = await _exchange(server, payload, auth, own, timeout)
        if response[0] == 429 and retry_rate_limit:
            await asyncio.sleep(_retry_after(response[2]))
            response = await _exchange(server, payload, auth, own, timeout)
            if response[0] == 429:
                raise ConnectionError("the server is rate-limiting the scan (HTTP 429)")
    except (ConnectionError, TimeoutError) as e:
        record_failure(e)
        raise
    record_answer()
    return response
