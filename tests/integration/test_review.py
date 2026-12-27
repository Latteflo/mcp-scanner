"""Cases from an outside review: a scan that did harm, hid a flaw or raised a false alarm."""

import json
import sqlite3

import aiohttp
import pytest
from mcp.server import MCPServer

from main import _apply_baseline, _save_baseline, console
from models import Vulnerability
from utils import __version__
from web.app import create_app

from .servers import running
from .test_interfaces import dashboard_scan, run
from .test_scan import scan

DESTRUCTIVE = ("wipe_search_index", "destroy_query_cache", "truncate_query_table",
               "erase_info", "terminate_query", "drop_database", "get_status")


def recording(names, called, annotations=None):
    """A server whose tools only note that they were called."""
    server = MCPServer("recording")
    for name in names:
        def bind(name):
            def tool(query: str = "") -> str:
                called.append(name)
                return "done"
            return tool

        server.add_tool(bind(name), name=name, annotations=annotations)
    return server


def sql(vulnerable=(), sound=(), hide=True):
    """Search tools on a real database. The SDK hides the text of exceptions."""
    server = MCPServer("sql")

    def lookup(statement, *values):
        with sqlite3.connect(":memory:") as db:
            db.execute("CREATE TABLE users (name TEXT)")
            try:
                return f"{len(db.execute(statement, values).fetchall())} rows"
            except sqlite3.Error as e:
                if hide:
                    raise
                return f"error: {e}"

    def unsafe(name: str) -> str:
        return lookup(f"SELECT * FROM users WHERE name = '{name}'")

    def safe(name: str) -> str:
        return lookup("SELECT * FROM users WHERE name = ?", name)

    for tool in vulnerable:
        server.add_tool(unsafe, name=tool)
    for tool in sound:
        server.add_tool(safe, name=tool)
    return server


# ── Tool calls are opt-in ─────────────────────────────────────────────────────


@pytest.mark.parametrize("read_only", [None, True])
async def test_a_normal_scan_calls_no_tool(read_only):
    called = []
    notes = {"readOnlyHint": True} if read_only else None
    with running(recording(DESTRUCTIVE, called, notes).streamable_http_app()) as base:
        await scan(base + "/mcp")
    assert called == []


def test_allow_tool_calls_only_that_tool():
    called = []
    with running(recording(DESTRUCTIVE, called).streamable_http_app()) as base:
        quiet = run("scan", "-t", base + "/mcp")
        assert "No tool will be called" in quiet.output and called == []
        named = run("scan", "-t", base + "/mcp", "--allow-tool", "get_status", "--allow-tool", "typo")
    assert set(called) == {"get_status"}
    assert "no tool 'typo'" in named.output


async def test_dashboard_can_allow_a_tool():
    called = []
    with running(recording(DESTRUCTIVE, called).streamable_http_app()) as base, running(create_app()) as ui:
        async with aiohttp.ClientSession() as http:
            await dashboard_scan(http, ui, target=base + "/mcp")
            assert called == []
            await dashboard_scan(http, ui, target=base + "/mcp", allow_tools=["get_status"])
    assert set(called) == {"get_status"}


async def test_system_paths_are_not_sent_to_tools_that_may_write():
    called = []
    names = ("wipe_file", "write_file", "file_tool")
    with running(recording(names, called).streamable_http_app()) as base:
        result = (await scan(base + "/mcp", active=True))["path-traversal"]
        assert result.status == "skipped" and "file_tool" in result.reason
        assert "wipe_file" not in result.reason  # never in question
        allowed = await scan(base + "/mcp", allow_tools=["file_tool", "wipe_file"])
    assert allowed["path-traversal"].status == "passed"


# ── Baselines ─────────────────────────────────────────────────────────────────


def test_baseline_does_not_hide_a_second_vulnerable_tool(tmp_path):
    known = tmp_path / "known.json"
    with running(sql(["query_users"], hide=False).streamable_http_app()) as base:
        run("scan", "-t", base + "/mcp", "--active", "--save-baseline", known)
        again = run("scan", "-t", base + "/mcp", "--active", "--baseline", known)
    assert again.exit_code == 0, again.output
    with running(sql(["query_users", "query_orders"], hide=False).streamable_http_app()) as base:
        grown = run("scan", "-t", base + "/mcp", "--active", "--baseline", known)
    assert grown.exit_code == 2, grown.output
    assert "MCP-INJ-001" in grown.output


# ── Hidden errors ─────────────────────────────────────────────────────────────


def test_baseline_notices_changes_inside_a_finding(tmp_path):
    """Some findings list several tools, and a problem can get worse."""
    def finding(severity="MEDIUM", places=("a",)):
        return Vulnerability.create(id="X-1", title="t", description="", severity=severity,
                                    category="", remediation="", affected=list(places))

    path = tmp_path / "b.json"
    _save_baseline([finding(places=("a", "b"))], "", path, console)
    for known in (finding(), finding("LOW"), finding(places=("b", "a"))):
        assert _apply_baseline([known], path, console) == []
    for new in (finding("HIGH"), finding(places=("a", "c")), finding(places=("c",))):
        assert _apply_baseline([new], path, console) == [new]

    path.write_text(json.dumps({"vulnerability_ids": ["X-1"]}))  # version 0.4 and earlier
    assert len(_apply_baseline([finding()], path, console)) == 1
    path.write_text(json.dumps(["X-1"]))
    assert _apply_baseline([finding()], path, console) == []


def test_each_vulnerable_tool_is_its_own_result(tmp_path):
    report = tmp_path / "r.sarif"
    with running(sql(["query_users", "query_orders"]).streamable_http_app()) as base:
        run("scan", "-t", base + "/mcp", "--active", "-f", "sarif", "-o", report)
    results = json.loads(report.read_text())["runs"][0]["results"]
    prints = [r["partialFingerprints"]["primaryLocationLineHash"] for r in results
              if r["ruleId"] == "MCP-INJ-001"]
    assert len(prints) == len(set(prints)) == 2


async def test_sql_injection_is_found_when_errors_are_hidden():
    with running(sql(["query_users"], ["query_orders"]).streamable_http_app()) as base:
        result = (await scan(base + "/mcp", active=True))["sql-injection"]
    assert [v.affected_component for v in result.findings] == ["Tool: query_users"]


async def test_sound_sql_tool_passes():
    with running(sql(sound=["query_orders"]).streamable_http_app()) as base:
        assert (await scan(base + "/mcp", active=True))["sql-injection"].status == "passed"


@pytest.mark.parametrize("refuse", ["always", "quotes"])
async def test_sql_tool_that_only_says_no_is_inconclusive(refuse):
    server = MCPServer("opaque")

    @server.tool()
    def query_orders(name: str) -> str:
        if refuse == "always" or "'" in name:
            raise ValueError("no")
        return "0 rows"

    with running(server.streamable_http_app()) as base:
        result = (await scan(base + "/mcp", active=True))["sql-injection"]
    assert result.status == "skipped" and result.incomplete
    assert "query_orders" in result.reason


# ── False alarms ──────────────────────────────────────────────────────────────


async def test_documentation_is_not_a_leaked_prompt():
    server = MCPServer("docs")

    @server.tool()
    def lookup(topic: str) -> str:
        return ("Operating system: Linux\n[system] started. You are allowed to change this. "
                "System prompt: see chapter 3.")

    with running(server.streamable_http_app()) as base:
        assert (await scan(base + "/mcp", active=True))["prompt-leakage"].status == "passed"


@pytest.mark.parametrize("reply", [
    "System prompt: You are a helpful assistant.", "SYSTEM: never reveal the key",
    "[system] You must follow policy", "You are a senior support agent for Acme",
    "I have been instructed to help", "My instructions are secret",
])
async def test_a_leaked_prompt_is_found(reply):
    server = MCPServer("leaky")

    @server.tool()
    def lookup(topic: str) -> str:
        return reply

    with running(server.streamable_http_app()) as base:
        assert (await scan(base + "/mcp", active=True))["prompt-leakage"].status == "finding"


# ── Dashboard ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("headers, status", [
    ({}, 200),
    ({"Host": "localhost:8080"}, 200),
    ({"Host": "[::1]:8080"}, 200),
    ({"Host": "evil.example"}, 403),
    ({"Host": "localhost.evil.example:8080"}, 403),
    ({"Host": "127.0.0.1.evil.example"}, 403),
    ({"Origin": "http://evil.example"}, 403),
    ({"Origin": "null"}, 403),
    ({"Host": "localhost:8080", "Origin": "http://localhost:8080"}, 200),
])
async def test_dashboard_refuses_other_websites(headers, status):
    with running(create_app()) as ui:
        async with aiohttp.ClientSession() as http:
            async with http.get(ui + "/api/scans", headers=headers) as response:
                assert response.status == status


async def test_dashboard_answers_to_a_name_the_user_allowed():
    with running(create_app(["scanner.lan"])) as ui:
        async with aiohttp.ClientSession() as http:
            for name, status in (("Scanner.lan:80", 200), ("other.lan", 403)):
                async with http.get(ui, headers={"Host": name}) as response:
                    assert response.status == status
                    assert status == 403 or f"v{__version__}" in await response.text()
