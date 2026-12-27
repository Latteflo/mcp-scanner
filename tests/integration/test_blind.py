"""Flaws in tools that hide their output, and sound tools that look the same."""

import subprocess
import urllib.request
import xml.sax
from io import StringIO

import pytest
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .servers import running
from .test_scan import scan


def serve(tool, name):
    server = MCPServer("quiet")
    server.add_tool(tool, name=name)
    return running(server.streamable_http_app())


async def result_of(check, tool, name):
    with serve(tool, name) as base:
        return (await scan(base + "/mcp", active=True))[check]


# ── Command injection ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("template", ["echo {}", "echo '{}'", "false {}"])
async def test_command_injection_without_output(template):
    def execute_job(command: str) -> str:
        subprocess.run(template.format(command), shell=True, capture_output=True, timeout=20)
        return "done"

    result = await result_of("command-injection", execute_job, "execute_job")
    assert result.status == "finding"
    assert result.findings[0].severity.value == "CRITICAL"


async def test_command_without_a_shell_passes():
    def execute_job(command: str) -> str:
        subprocess.run(["echo", command], capture_output=True, timeout=20)
        return "done"

    assert (await result_of("command-injection", execute_job, "execute_job")).status == "passed"


async def test_command_tool_that_always_fails_is_inconclusive():
    def execute_job(command: str) -> str:
        raise ValueError("no")

    result = await result_of("command-injection", execute_job, "execute_job")
    assert result.status == "skipped" and "inconclusive: execute_job" in result.reason


# ── SSRF ──────────────────────────────────────────────────────────────────────


def fetched(url):
    with urllib.request.urlopen(url, timeout=2) as response:
        return response.read().decode(errors="replace")


@pytest.mark.parametrize("shows, severity", [(False, "HIGH"), (True, "CRITICAL")])
async def test_ssrf_is_seen_at_the_listener(shows, severity):
    def fetch_page(url: str) -> str:
        try:
            text = fetched(url)
        except OSError:
            text = ""
        return text if shows else "done"

    result = await result_of("ssrf", fetch_page, "fetch_page")
    assert result.status == "finding"
    assert result.findings[0].severity.value == severity


async def test_refused_addresses_pass():
    def fetch_page(url: str) -> str:
        if "google" in url:
            raise ToolError("could not resolve the host")
        return "This address is not allowed"

    assert (await result_of("ssrf", fetch_page, "fetch_page")).status == "passed"


@pytest.mark.parametrize("reply", ["done", "Only https URLs are supported", "internal server error"])
async def test_silent_fetch_tool_is_inconclusive(reply):
    def fetch_page(url: str) -> str:
        return reply

    result = await result_of("ssrf", fetch_page, "fetch_page")
    assert result.status == "skipped" and "inconclusive: fetch_page" in result.reason


# ── XXE ───────────────────────────────────────────────────────────────────────


class Text(xml.sax.ContentHandler):
    def __init__(self):
        super().__init__()
        self.text = ""

    def characters(self, content):
        self.text += content


def parsed(document, external):
    parser, handler = xml.sax.make_parser(), Text()
    parser.setFeature(xml.sax.handler.feature_external_ges, external)
    parser.setContentHandler(handler)
    parser.parse(StringIO(document))
    return handler.text


async def test_xxe_is_seen_at_the_listener():
    def parse_xml(xml: str) -> str:
        parsed(xml, external=True)
        return "done"

    result = await result_of("xxe", parse_xml, "parse_xml")
    assert result.status == "finding"


@pytest.mark.parametrize("politely", [True, False])
async def test_parser_that_refuses_entities_passes(politely):
    def parse_xml(xml: str) -> str:
        if "<!DOCTYPE" in xml:
            if politely:
                return "DTDs are not allowed"
            raise ValueError("refused")
        parsed(xml, external=False)
        return "done"

    assert (await result_of("xxe", parse_xml, "parse_xml")).status == "passed"


@pytest.mark.parametrize("works", [True, False])
async def test_silent_xml_tool_is_inconclusive(works):
    def parse_xml(xml: str) -> str:
        if not works:
            raise ValueError("no")
        return "done"

    result = await result_of("xxe", parse_xml, "parse_xml")
    assert result.status == "skipped" and "inconclusive: parse_xml" in result.reason


async def test_xml_tool_that_shows_text_unexpanded_passes():
    def parse_xml(xml: str) -> str:
        import re
        return re.sub(r"<!DOCTYPE.*?\]>|<[^>]*>", "", xml, flags=re.DOTALL)

    assert (await result_of("xxe", parse_xml, "parse_xml")).status == "passed"
