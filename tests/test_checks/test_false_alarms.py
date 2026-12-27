"""Findings that well-behaved servers used to get, seen on the official reference servers."""

from unittest.mock import AsyncMock, patch

import pytest

from src.checks.ai_specific import check_indirect_injection_risk
from src.checks.confused_deputy import check_confused_deputy
from src.checks.ssrf import _SSRF_HIT_INDICATORS, _SSRF_PROBES, check_ssrf
from src.models import MCPServer


def make_server(tools, params=(), **fields):
    schema = {"properties": {name: {"type": "string"} for name in params}}
    return MCPServer(
        host="localhost", port=1, tools=tools, tool_schemas={t: schema for t in tools}, **fields
    )


def test_no_ssrf_proof_is_part_of_a_probe():
    for probe in _SSRF_PROBES:
        assert not [i for i in _SSRF_HIT_INDICATORS if i in probe.lower()]


async def test_file_tool_that_names_a_normalised_url_is_no_ssrf():
    async def post(server, request, timeout):
        path = request["params"]["arguments"]["source"].replace("//", "/")
        return 200, f"Access denied - path outside allowed directories: /app/{path}", {}

    with patch("src.checks.ssrf.mcp_post", new=AsyncMock(side_effect=post)):
        assert await check_ssrf(make_server(["move_file"], ["source"])) is None


async def test_source_is_a_url_only_if_something_says_so():
    assert await check_indirect_injection_risk(make_server(["move_file"], ["source"])) is None
    described = make_server(
        ["load"], ["source"], tool_descriptions={"load": "Load a page from a URL"}
    )
    assert (await check_indirect_injection_risk(described)).severity.value == "HIGH"


async def test_writing_a_file_brings_no_content_in():
    assert await check_indirect_injection_risk(make_server(["write_file"], ["path"])) is None
    assert await check_indirect_injection_risk(make_server(["read_file"], ["path"]))


@pytest.mark.parametrize("tools, found", [
    (["get_env", "get_annotated_message"], False),
    (["get_env", "toggle_subscriber_updates"], False),
    (["fetchPage", "sendEmail"], True),
    (["search_web", "execute_command"], True),
])
async def test_tool_chaining_goes_by_whole_words(tools, found):
    reply = AsyncMock(return_value=(200, "{}", {}))
    with patch("src.checks.confused_deputy.mcp_post", new=reply):
        assert bool(await check_confused_deputy(make_server(tools))) is found


async def test_tool_chaining_believes_read_only_annotations():
    server = make_server(
        ["get_env", "trigger_report"],
        tool_annotations={"trigger_report": {"readOnlyHint": True}},
    )
    assert await check_confused_deputy(server) is None
