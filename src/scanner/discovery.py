"""
MCP Server Discovery Module
Connects to an MCP server and lists what it exposes
"""

import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional

# Fix imports
sys.path.insert(0, str(Path(__file__).parent.parent))
from models import MCPServer
from utils.logger import get_logger
from utils.stdio import display_command
from utils.text import printable
from utils.transport import (
    Negotiation,
    close,
    header,
    mcp_post,
    negotiate,
    negotiate_stdio,
    parse_reply,
)

logger = get_logger("discovery")

# Where servers usually live when the user gives only a host.
_COMMON_PATHS = ("/mcp", "/sse")
_MAX_PAGES = 50


class MCPDiscovery:
    """Discovers and probes MCP servers"""

    def __init__(
        self,
        verify_ssl: bool = True,
        token: Optional[str] = None,
        active: bool = False,
        allow_tools: Iterable[str] = (),
    ):
        self.verify_ssl = verify_ssl
        self.token = token
        self.active = active
        self.allow_tools = list(allow_tools)
        self.timeout = 10.0
        #: Why the last probe_server() call returned None.
        self.error = ""

    async def probe_server(self, target: str) -> Optional[MCPServer]:
        """
        Connect to an MCP server and list its tools and resources.

        Returns None when the target does not speak MCP, with the reason in
        ``self.error``. A server that demands a login we do not have is still
        returned, with ``login_required`` set, so its outside can be checked.
        """
        target = target.strip()
        if target.startswith("sse://"):
            target = "http://" + target.removeprefix("sse://")
        if not re.match(r"https?://", target, re.IGNORECASE):
            if "://" in target:
                self.error = "only http:// and https:// targets are supported"
                return None
            target = f"http://{target}"

        try:
            server = MCPServer.from_url(
                target,
                verify_ssl=self.verify_ssl,
                auth_token=self.token,
                active_probing=self.active,
                allowed_tools=self.allow_tools,
            )
        except ValueError:
            self.error = "the target is not a valid URL"
            return None

        given_path = server.path
        paths = [given_path]
        if given_path in ("", "/"):
            paths += _COMMON_PATHS

        auth = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        first: Optional[Negotiation] = None
        login_path: Optional[str] = None
        for path in paths:
            server.path = path
            attempt = await negotiate(server.endpoint, auth, self.verify_ssl, self.timeout)
            if attempt.session:
                return await self._describe(server, attempt)
            if login_path is None and self._is_mcp_login(attempt):
                login_path = path
            first = first or attempt
            if not attempt.status:
                break  # Nothing is listening, so other paths will not help.

        if login_path is not None:
            server.path = login_path
            server.has_authentication = True
            server.login_required = True
            logger.info(f"MCP server at {server.url} requires a login")
            return server

        assert first is not None
        self.error = first.error
        if first.denied:
            self.error = (
                f"HTTP {first.status}: the target requires a login and does not identify "
                "itself as an MCP server"
            )
        logger.warning(f"No MCP server found at {server.origin}{given_path}: {self.error}")
        return None

    async def probe_command(
        self, command: List[str], env: Optional[Dict[str, str]] = None
    ) -> Optional[MCPServer]:
        """
        Start an MCP server that speaks stdio and list its tools and resources.

        Returns None if that fails, with the reason in ``self.error``. The caller
        must stop the server with ``utils.transport.close``.
        """
        server = MCPServer(
            host="localhost",
            port=0,
            protocol="stdio",
            command=command,
            command_env=env or {},
            display=display_command(command),
            active_probing=self.active,
            allowed_tools=self.allow_tools,
        )
        attempt = await negotiate_stdio(command, server.command_env)
        if attempt.session is None:
            self.error = attempt.error
            return None
        try:
            return await self._describe(server, attempt)
        except BaseException:
            await close(server)
            raise

    @staticmethod
    def _is_mcp_login(attempt: Negotiation) -> bool:
        """MCP uses OAuth bearer tokens, so that challenge marks a protected server."""
        challenge = header(attempt.headers, "www-authenticate").lower()
        return attempt.denied and "bearer" in challenge

    async def _describe(self, server: MCPServer, attempt: Negotiation) -> MCPServer:
        session = attempt.session
        assert session is not None
        server._session = session
        server.transport = session.transport
        server.protocol_version = session.version
        server.capabilities = session.capabilities
        server.name = printable(session.server_info.get("name") or "") or None
        server.version = printable(session.server_info.get("version") or "") or None
        logger.info(f"MCP {session.version} over {session.transport} at {server.url}")

        tools = await self._list(server, "tools")
        server.tools = [t["name"] for t in tools if isinstance(t.get("name"), str)]
        named = [t for t in tools if isinstance(t.get("name"), str)]
        server.tool_schemas = {t["name"]: t.get("inputSchema") or {} for t in named}
        server.tool_descriptions = {t["name"]: t.get("description") or "" for t in named}
        server.tool_annotations = {t["name"]: t.get("annotations") or {} for t in named}

        resources = await self._list(server, "resources")
        server.resources = [str(r["uri"]) for r in resources if r.get("uri")]
        logger.info(f"Found {len(server.tools)} tools and {len(server.resources)} resources")

        server.has_authentication = server.login_required or await self._demands_login(server)
        return server

    async def _list(self, server: MCPServer, kind: str) -> list[dict]:
        """Fetch every page of tools/list or resources/list."""
        items: list[dict] = []
        cursor = None
        for page in range(_MAX_PAGES):
            request = {"jsonrpc": "2.0", "method": f"{kind}/list", "id": page + 2}
            if cursor:
                request["params"] = {"cursor": cursor}
            try:
                status, text, _ = await mcp_post(server, request, timeout=self.timeout)
            except (ConnectionError, TimeoutError) as e:
                server.metadata[f"{kind}_error"] = str(e)
                logger.warning(f"Could not list {kind}: {e}")
                break
            if status in (401, 403) and kind == "tools":
                server.login_required = True
            result = parse_reply(text).get("result")
            if not isinstance(result, dict):
                break
            items += [item for item in result.get(kind) or [] if isinstance(item, dict)]
            cursor = result.get("nextCursor")
            if not cursor:
                break
        return items

    async def _demands_login(self, server: MCPServer) -> bool:
        """
        Whether a client without credentials is kept out.

        When we got in without a token, it is not. Otherwise ask again without it.
        """
        if not server.auth_token:
            return False
        request = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}
        try:
            _, text, _ = await mcp_post(
                server, request, timeout=self.timeout, authenticate=False
            )
        except (ConnectionError, TimeoutError) as e:
            logger.debug(f"Authentication probe failed: {e}")
            return True
        return "result" not in parse_reply(text)
