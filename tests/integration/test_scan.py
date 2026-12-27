"""Full scans of real servers: flaws are found, and sound servers are left alone."""

import base64
import hashlib
import hmac

import pytest

from src.scanner import MCPDiscovery, SecurityAnalyzer

from . import servers
from .servers import running


async def scan(url, token=None, active=False, allow_tools=()):
    server = await MCPDiscovery(token=token, active=active, allow_tools=allow_tools).probe_server(url)
    assert server is not None
    analyzer = SecurityAnalyzer()
    await analyzer.scan(server)
    return {r.key: r for r in analyzer.results}


@pytest.fixture(autouse=True)
def forget_calls():
    servers.calls.clear()


GENERATIONS = pytest.mark.parametrize(
    "app, path",
    [
        (lambda s: s.streamable_http_app(), "/mcp"),
        (lambda s: servers.without_stateless(s.streamable_http_app()), "/mcp"),
        (lambda s: s.sse_app(), "/sse"),
    ],
    ids=["stateless", "session", "http+sse"],
)

INJECTIONS = ("sql-injection", "command-injection", "path-traversal", "xxe", "ssrf",
              "prompt-leakage", "resource-traversal")


@GENERATIONS
async def test_finds_real_flaws(app, path):
    with running(app(servers.vulnerable())) as base:
        results = await scan(base + path, active=True)
    assert results["command-injection"].status == "finding"
    assert results["path-traversal"].status == "finding"
    assert results["authentication"].status == "finding"
    assert not [r.key for r in results.values() if r.status == "error"]


async def test_only_named_tools_are_called():
    with running(servers.vulnerable().streamable_http_app()) as base:
        results = await scan(base + "/mcp", allow_tools=["read_file"])
    assert servers.calls == []
    assert results["command-injection"].status == "skipped"
    assert "--active" in results["command-injection"].reason
    assert "execute_command" in results["command-injection"].reason
    assert results["path-traversal"].status == "finding"  # named, so tested


@GENERATIONS
@pytest.mark.parametrize("server", [servers.safe, servers.echo])
async def test_no_false_alarms(app, path, server):
    with running(app(server())) as base:
        results = await scan(base + path, active=True)
    alarms = {k: results[k].findings for k in INJECTIONS if results[k].status == "finding"}
    assert not alarms
    assert results["command-injection"].status == "passed"
    assert results["path-traversal"].status == "passed"
    assert results["protocol-version"].status == "passed"


def _jwt_signed_with(secret: bytes):
    def accepts(token: str) -> bool:
        head, _, signature = token.rpartition(".")
        digest = hmac.new(secret, head.encode(), hashlib.sha256).digest()
        return bool(head) and signature == base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    return accepts


@pytest.mark.parametrize("wrap", [lambda a: a, servers.without_stateless], ids=["stateless", "session"])
@pytest.mark.parametrize("secret, expected", [(b"secret", "finding"), (b"k9$long-random", "passed")])
async def test_weak_jwt_secret_is_found_without_a_token(wrap, secret, expected):
    app = servers.with_login(wrap(servers.safe().streamable_http_app()), _jwt_signed_with(secret))
    with running(app) as base:
        results = await scan(base + "/mcp")
    assert results["jwt"].status == expected
    assert results["authentication"].status == "passed"
    assert results["command-injection"].status == "skipped"
    assert "login" in results["command-injection"].reason


async def test_with_a_token_the_inside_is_scanned():
    app = servers.with_login(servers.vulnerable().streamable_http_app(), lambda t: t == "good")
    with running(app) as base:
        results = await scan(base + "/mcp", token="good", active=True)
    assert results["authentication"].status == "passed"
    assert results["command-injection"].status == "finding"


async def test_server_that_stops_answering_does_not_pass():
    with running(servers.safe().streamable_http_app()) as base:
        server = await MCPDiscovery(active=True).probe_server(base + "/mcp")
    analyzer = SecurityAnalyzer()
    await analyzer.scan(server)
    status = {r.key: r.status for r in analyzer.results}
    for key in ("cors", "headers", "error-disclosure", "command-injection", "path-traversal", "ssrf"):
        assert status[key] == "error", key


async def test_rate_limited_scan_does_not_pass():
    app = servers.with_rate_limit(servers.safe().streamable_http_app(), limit=10)
    with running(app) as base:
        results = await scan(base + "/mcp", active=True)
    assert results["path-traversal"].status == "error"
    assert "429" in results["path-traversal"].reason
    assert results["rate-limiting"].status == "passed"
