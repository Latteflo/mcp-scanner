"""Which tools a scan may call, and what it sends them."""

import pytest

from src.models import MCPServer
from src.utils.probe import strip_echo, tool_arguments
from src.utils.safety import looks_mutating, may_call
from src.utils.transport import public_url


def server(tool="t", schema=None, annotations=None, active=False):
    return MCPServer(
        host="localhost", port=1, tools=[tool], active_probing=active,
        tool_schemas={tool: schema or {}}, tool_annotations={tool: annotations or {}},
    )


@pytest.mark.parametrize("name", ["read_file", "delete_user", "frobnicate", ""])
@pytest.mark.parametrize("annotations", [{}, {"readOnlyHint": True}])
def test_only_the_user_decides_which_tools_are_called(name, annotations):
    target = server(name, annotations=annotations)
    assert not may_call(target, name)
    target.allowed_tools = ["other"]
    assert not may_call(target, name)
    target.allowed_tools = [name]
    assert may_call(target, name)
    assert may_call(server(name, active=True), name)


def test_a_read_only_label_does_not_clear_a_suspicious_name():
    assert looks_mutating(server("wipe_file", annotations={"readOnlyHint": True}), "wipe_file")
    assert looks_mutating(server("get_x", annotations={"readOnlyHint": False}), "get_x")
    assert not looks_mutating(server("get_x"), "get_x")


def test_arguments_fill_in_what_the_schema_requires():
    schema = {
        "properties": {
            "path": {"type": "string"},
            "note": {"type": "string"},
            "mode": {"type": "string", "enum": ["text", "binary"]},
            "limit": {"type": "integer", "minimum": 5},
            "extra": {"type": "integer"},
        },
        "required": ["path", "note", "mode", "limit"],
    }
    assert tool_arguments(server(schema=schema), "t", "X", ("path",)) == {
        "path": "X", "note": "test", "mode": "text", "limit": 5,
    }


def test_payload_goes_everywhere_when_no_name_matches():
    schema = {"properties": {"a": {"anyOf": [{"type": "string"}, {"type": "null"}]}, "b": {"type": "string"}}}
    assert tool_arguments(server(schema=schema), "t", "X", ("path",)) == {"a": "X", "b": "X"}


def test_tool_without_text_input_is_not_probed():
    schema = {"properties": {"n": {"type": "integer"}}, "required": ["n"]}
    assert tool_arguments(server(schema=schema), "t", "X", ("path",)) is None


@pytest.mark.parametrize("payload", ["a'b", 'say "hi"\\', "<!DOCTYPE x>"])
def test_echoes_are_removed_however_they_are_quoted(payload):
    import html
    import json

    for echoed in (payload, json.dumps(payload), json.dumps(json.dumps(payload)), html.escape(payload)):
        assert payload not in strip_echo(f"before {echoed} after", payload)
        assert "after" in strip_echo(f"before {echoed} after", payload)


@pytest.mark.parametrize(
    "url, shown",
    [
        ("https://user:pw@host:1/mcp?key=s#f", "https://host:1/mcp"),
        ("host/mcp?key=s", "host/mcp"),
        ("http://[bad?key=s", "http://[bad"),
    ],
)
def test_public_url_drops_secrets(url, shown):
    assert public_url(url) == shown
