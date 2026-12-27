"""The scanner connects to real servers, and only to MCP servers."""

import json

import pytest

from src.scanner import MCPDiscovery
from utils.probe import track_probes
from utils.transport import mcp_post

from . import servers
from .servers import running

LIST = {"jsonrpc": "2.0", "method": "tools/list", "id": 7}


@pytest.mark.parametrize(
    "app, path, transport, version",
    [
        (lambda: servers.safe().streamable_http_app(), "/mcp", "streamable-http", "2026-07-28"),
        (lambda: servers.safe().streamable_http_app(json_response=True), "/mcp", "streamable-http", "2026-07-28"),
        (lambda: servers.without_stateless(servers.safe().streamable_http_app()), "/mcp", "streamable-http", "2025-11-25"),
        (lambda: servers.without_stateless(servers.safe().streamable_http_app(stateless_http=True)), "/mcp", "streamable-http", "2025-11-25"),
        (lambda: servers.safe().sse_app(), "/sse", "sse", "2024-11-05"),
    ],
    ids=["stateless-stream", "stateless-json", "session", "no-session", "http+sse"],
)
@pytest.mark.parametrize("explicit_path", [True, False], ids=["full-url", "host-only"])
async def test_connects_and_lists_tools(app, path, transport, version, explicit_path):
    with running(app()) as base:
        server = await MCPDiscovery().probe_server(base + (path if explicit_path else ""))
        assert server is not None
        assert (server.transport, server.protocol_version) == (transport, version)
        assert server.url == base + path
        assert "fetch_url" in server.tools
        assert server.tool_schemas["fetch_url"]["properties"]["url"]["type"] == "string"
        assert not server.has_authentication

        status, text, _ = await mcp_post(server, LIST)
        assert status == 200
        assert len(json.loads(text)["result"]["tools"]) == len(server.tools)


async def test_web_page_that_mentions_mcp_is_not_a_server():
    with running(servers.web_page()) as base:
        discovery = MCPDiscovery()
        assert await discovery.probe_server(base + "/blog") is None
        assert "not an MCP reply" in discovery.error


async def test_nothing_listening_is_reported_as_such():
    discovery = MCPDiscovery()
    assert await discovery.probe_server("http://127.0.0.1:1/mcp") is None
    assert "connection failed" in discovery.error


@pytest.mark.parametrize("target", ["ftp://example.com/mcp", "http://host:notaport/mcp", "http://[bad/mcp"])
async def test_unusable_targets_give_a_reason(target):
    discovery = MCPDiscovery()
    assert await discovery.probe_server(target) is None
    assert discovery.error


@pytest.mark.parametrize("wrap", [lambda a: a, servers.without_stateless], ids=["stateless", "session"])
async def test_login(wrap):
    app = servers.with_login(wrap(servers.safe().streamable_http_app()), lambda t: t == "good")
    with running(app) as base:
        for token in (None, "wrong"):
            server = await MCPDiscovery(token=token).probe_server(base + "/mcp")
            assert server is not None
            assert server.login_required and server.has_authentication
            assert server.tools == []

        server = await MCPDiscovery(token="good").probe_server(base + "/mcp")
        assert server.has_authentication and not server.login_required
        assert "add" in server.tools
        assert "good" not in repr(server) + json.dumps(server.to_dict(), default=str)


async def test_token_that_was_not_needed_does_not_count_as_authentication():
    with running(servers.safe().streamable_http_app()) as base:
        server = await MCPDiscovery(token="any").probe_server(base + "/mcp")
        assert not server.has_authentication


async def test_api_key_in_url_is_used_but_not_shown():
    app = servers.with_api_key(servers.safe().streamable_http_app(), "s3cret")
    with running(app) as base:
        server = await MCPDiscovery().probe_server(f"{base}/mcp?key=s3cret")
        assert "add" in server.tools
        assert server.url == base + "/mcp"
        assert "s3cret" not in repr(server) + json.dumps(server.to_dict(), default=str)


async def test_redirect_to_another_host_is_not_followed():
    visits: list = []
    with running(servers.recorder(visits)) as elsewhere:
        with running(servers.redirecting_to(elsewhere + "/mcp", visits)) as base:
            assert await MCPDiscovery(token="good").probe_server(base + "/mcp") is None
    assert visits == []


async def test_expired_session_is_renewed():
    app = servers.without_stateless(servers.safe().streamable_http_app())
    with running(app) as base:
        server = await MCPDiscovery().probe_server(base + "/mcp")
        server._session.session_id = "0" * 32
        status, text, _ = await mcp_post(server, LIST)
        assert status == 200 and "result" in json.loads(text)


async def test_rate_limited_replies_count_as_failures():
    app = servers.with_rate_limit(servers.safe().streamable_http_app(), limit=4)
    with running(app) as base:
        server = await MCPDiscovery().probe_server(base + "/mcp")
        with track_probes() as log:
            with pytest.raises(ConnectionError, match="429"):
                for _ in range(5):
                    await mcp_post(server, LIST)
        assert log.failed == 1
