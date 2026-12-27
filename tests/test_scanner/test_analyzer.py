"""
Tests for SecurityAnalyzer.

The central promise: finding nothing is only called a pass when something was
really tested. Checks against real servers live in tests/integration.
"""

import re
from pathlib import Path
from unittest.mock import patch

import pytest

from src.scanner import SecurityAnalyzer
from checks.registry import CHECKS, Check
from utils.probe import record_answer, record_failure, record_withheld
from src.models import MCPServer, Severity, Vulnerability


_POSTURE = {"authentication", "encryption", "tool-exposure", "configuration"}


def silence_network_checks():
    """
    Limit the analyzer to the checks that only look at MCPServer fields.

    Without it, checks would try to reach a server that does not exist.
    """
    return patch(
        "src.scanner.analyzer.CHECKS", [c for c in CHECKS if c.key in _POSTURE]
    )


def make_check(run, **options):
    return Check("probe", "Probe", ("TEST-001",), "LOW", run, **options)


async def outcome_of(run, server=None, **options):
    analyzer = SecurityAnalyzer()
    analyzer.checks = [make_check(run, **options)]
    await analyzer.scan(server or MCPServer(host="localhost", port=1, tools=["t"]))
    return analyzer.results[0]


@pytest.mark.asyncio
async def test_check_that_sends_nothing_is_not_a_pass():
    async def run(server):
        return None

    assert (await outcome_of(run)).status == "skipped"
    assert (await outcome_of(run, static=True)).status == "passed"


@pytest.mark.asyncio
async def test_swallowed_connection_error_is_not_a_pass():
    async def run(server):
        record_answer()
        record_failure("gone")

    result = await outcome_of(run)
    assert result.status == "error"
    assert "1 of 2 requests failed: gone" in result.reason


@pytest.mark.asyncio
async def test_crashing_check_does_not_stop_the_scan():
    async def crash(server):
        raise KeyError("oops")

    async def fine(server):
        record_answer()

    analyzer = SecurityAnalyzer()
    analyzer.checks = [make_check(crash), make_check(fine)]
    await analyzer.scan(MCPServer(host="localhost", port=1))
    assert [r.status for r in analyzer.results] == ["error", "passed"]


@pytest.mark.asyncio
async def test_partly_withheld_check_is_not_a_pass():
    async def run(server):
        record_answer()
        record_withheld("delete_all")

    result = await outcome_of(run)
    assert result.status == "skipped"
    assert "delete_all" in result.reason and "partly" in result.reason


@pytest.mark.asyncio
async def test_tool_checks_say_why_there_are_no_tools():
    async def run(server):
        raise AssertionError("must not run")

    locked = MCPServer(host="localhost", port=1, login_required=True)
    broken = MCPServer(host="localhost", port=1, metadata={"tools_error": "timed out"})
    empty = MCPServer(host="localhost", port=1)
    assert "login" in (await outcome_of(run, locked, needs_tools=True)).reason
    assert (await outcome_of(run, broken, needs_tools=True)).status == "error"
    assert (await outcome_of(run, empty, needs_tools=True)).status == "skipped"


def test_registry_covers_every_id_the_checks_can_report():
    source = "".join(p.read_text() for p in Path("src/checks").glob("*.py"))
    reported = set(re.findall(r'id="(MCP-[A-Z]+-\d+)"', source))
    listed = [i for c in CHECKS for i in c.ids]
    assert reported == set(listed)
    assert len(listed) == len(set(listed))


@pytest.mark.asyncio
async def test_analyzer_starts_empty():
    """Freshly constructed analyzer has no accumulated state."""
    analyzer = SecurityAnalyzer()
    assert analyzer.vulnerabilities == []


@pytest.mark.asyncio
async def test_missing_auth_is_flagged_critical():
    """
    has_authentication=False → MCP-AUTH-001 CRITICAL.

    This is a pure property check — no HTTP call is made regardless of mocking.
    We still silence network checks so the assertion on critical count is exact.
    """
    server = MCPServer(
        host="localhost",
        port=9001,  # non-default port so config check doesn't add noise
        protocol="https",
        has_authentication=False,
        has_encryption=True,
    )

    with silence_network_checks():
        analyzer = SecurityAnalyzer()
        vulns = await analyzer.scan(server)

    ids = {v.id for v in vulns}
    assert "MCP-AUTH-001" in ids
    auth_vuln = next(v for v in vulns if v.id == "MCP-AUTH-001")
    assert auth_vuln.severity == Severity.CRITICAL


@pytest.mark.asyncio
async def test_unencrypted_connection_is_flagged_high():
    """has_encryption=False → MCP-CRYPTO-001 HIGH."""
    server = MCPServer(
        host="localhost",
        port=9001,
        protocol="http",
        has_authentication=True,
        has_encryption=False,
    )

    with silence_network_checks():
        analyzer = SecurityAnalyzer()
        vulns = await analyzer.scan(server)

    ids = {v.id for v in vulns}
    assert "MCP-CRYPTO-001" in ids
    crypto_vuln = next(v for v in vulns if v.id == "MCP-CRYPTO-001")
    assert crypto_vuln.severity == Severity.HIGH


@pytest.mark.asyncio
async def test_dangerous_tools_without_auth_are_critical():
    """
    Dangerous tools + no auth → CRITICAL.

    Severity is elevated when auth is missing because unauthenticated access
    to dangerous tools means any caller can use them.
    """
    server = MCPServer(
        host="localhost",
        port=9001,
        protocol="https",
        tools=["execute_command", "sql_query"],
        has_authentication=False,
        has_encryption=True,
    )

    with silence_network_checks():
        analyzer = SecurityAnalyzer()
        vulns = await analyzer.scan(server)

    tool_vulns = [v for v in vulns if v.id == "MCP-AUTHZ-001"]
    assert len(tool_vulns) == 1
    assert tool_vulns[0].severity == Severity.CRITICAL


@pytest.mark.asyncio
async def test_dangerous_tools_with_auth_are_high():
    """
    Dangerous tools + auth present → HIGH (not CRITICAL).

    Authentication reduces the blast radius even if the tools themselves
    are dangerous — at least the caller had to authenticate.
    """
    server = MCPServer(
        host="localhost",
        port=9001,
        protocol="https",
        tools=["execute_command"],
        has_authentication=True,
        has_encryption=True,
    )

    with silence_network_checks():
        analyzer = SecurityAnalyzer()
        vulns = await analyzer.scan(server)

    tool_vulns = [v for v in vulns if v.id == "MCP-AUTHZ-001"]
    assert len(tool_vulns) == 1
    assert tool_vulns[0].severity == Severity.HIGH


@pytest.mark.asyncio
async def test_default_port_flagged_low():
    """Port 3000 (and 8080, 5000) are well-known defaults → LOW config finding."""
    server = MCPServer(
        host="localhost",
        port=3000,
        protocol="https",
        has_authentication=True,
        has_encryption=True,
    )

    with silence_network_checks():
        analyzer = SecurityAnalyzer()
        vulns = await analyzer.scan(server)

    port_vulns = [v for v in vulns if v.id == "MCP-CONFIG-001"]
    assert len(port_vulns) == 1
    assert port_vulns[0].severity == Severity.LOW


@pytest.mark.asyncio
async def test_secure_server_has_no_critical_findings():
    """
    Well-configured server (auth + TLS + non-default port + safe tools) should
    produce zero CRITICAL findings.

    With network checks silenced, the only remaining checks are property-based.
    This gives us confidence the property checks don't over-report.
    """
    server = MCPServer(
        host="secure.example.com",
        port=12345,
        protocol="https",
        has_authentication=True,
        has_encryption=True,
        tools=["get_status", "list_resources"],  # no dangerous patterns
    )

    with silence_network_checks():
        analyzer = SecurityAnalyzer()
        vulns = await analyzer.scan(server)

    critical = [v for v in vulns if v.severity == Severity.CRITICAL]
    assert critical == [], (
        f"Expected no CRITICAL findings on a secure server, got: "
        f"{[v.id for v in critical]}"
    )


@pytest.mark.asyncio
async def test_finding_is_reported_with_compliance_mapping():
    """A finding from a check reaches the result list with its controls."""
    finding = Vulnerability.create(
        id="MCP-CORS-001", title="t", description="d", severity=Severity.HIGH,
        category="CORS", remediation="r",
    )

    async def run(server):
        return finding

    result = await outcome_of(run)
    assert result.status == "finding"
    assert result.findings == [finding]
    assert finding.compliance_frameworks
