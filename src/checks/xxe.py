"""
XML External Entity (XXE) Injection Check

MCP-INJ-007  XXE Injection via Tool XML Parameters

  Tools that accept XML input and parse it server-side are vulnerable to
  XXE if the XML parser has external entity processing enabled (the insecure
  default for many parsers). An attacker can:

    • Read arbitrary files: <!ENTITY xxe SYSTEM "file:///etc/passwd">
    • Perform SSRF via http:// entities
    • Cause DoS via recursive entity expansion ("billion laughs")

  Detection strategy:
    1. Identify tools with parameters whose names or types suggest XML input
       (xml, content, body, data, payload, document, input — combined with
       schema type: string and no format constraint).
    2. Send an XML payload with an internal entity that expands to a known
       marker string. If the marker appears in the response, the parser
       evaluated the entity (XXE confirmed).
    3. Also send a file:// entity payload and check for system file content.
    4. If the server runs on this machine, let an entity point to a listener of
       ours, which also catches parsers whose output is hidden.
    5. If the tool accepts entities but shows nothing of the document, say that
       the result is inconclusive.

  We deliberately avoid billion-laughs payloads — they can crash the server.
"""

import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).parent.parent))
from models import Vulnerability, Severity, MCPServer
from utils import mcp_post, strip_echo, tool_arguments
from utils.listener import Listener, listening
from utils.logger import get_logger
from utils.probe import judge_tools, tool_properties
from utils.transport import call_failed

logger = get_logger("xxe")

# Parameter names that commonly carry XML content
_XML_PARAM_NAMES = {
    "xml", "content", "body", "data", "payload", "document",
    "input", "text", "source", "raw", "markup", "soap", "request",
}

# Marker we embed — if it echoes back the parser evaluated the entity
_XXE_MARKER = "XXE_SCANNER_MARKER_7f3a9c"

# Payloads: (label, xml_string, confirmation_substring)
_XXE_PAYLOADS = [
    (
        "internal entity expansion",
        f'<?xml version="1.0"?><!DOCTYPE test [<!ENTITY xxe "{_XXE_MARKER}">]>'
        f"<test>&xxe;</test>",
        _XXE_MARKER,
    ),
    (
        "file:// entity read",
        '<?xml version="1.0"?><!DOCTYPE test [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        "<test>&xxe;</test>",
        "root:",   # /etc/passwd content
    ),
    (
        "file:// Windows entity read",
        '<?xml version="1.0"?><!DOCTYPE test ['
        '<!ENTITY xxe SYSTEM "file:///C:/Windows/System32/drivers/etc/hosts">]>'
        "<test>&xxe;</test>",
        "localhost",
    ),
]


def _xml_params_for_tool(server: MCPServer, tool_name: str) -> list[str]:
    """Return parameter names likely to carry XML for the given tool."""
    schemas = getattr(server, "tool_schemas", {}) or {}
    schema = schemas.get(tool_name, {})
    props = (
        schema.get("properties")
        or schema.get("inputSchema", {}).get("properties")
        or {}
    )
    candidates = []
    for param, defn in props.items():
        if param.lower() in _XML_PARAM_NAMES:
            candidates.append(param)
        elif isinstance(defn, dict) and defn.get("type") == "string":
            # No format hint — could be XML; include as a fallback
            if param.lower() in ("content", "body", "data", "input", "text", "raw"):
                candidates.append(param)
    return candidates


# How a tool says that it does not accept entities, if it does not fail.
_REFUSAL = re.compile(
    r"(?:entit(?:y|ies)|dtds?|doctype)\W.{0,60}?(?:forbidden|not (?:allowed|supported|permitted)|disabled|prohibited)"
    r"|(?:Entities|DTD)Forbidden",
    re.IGNORECASE,
)

# A document without entities, to learn what the tool does with a normal one.
_PLAIN_TEXT = "mcpscanner_text"
_PLAIN = f'<?xml version="1.0"?><test>{_PLAIN_TEXT}</test>'


def _surely_takes_xml(server: MCPServer, tool: str, params: List[str]) -> bool:
    """Whether silence of this tool is worth a remark. Many tools take a "content"."""
    known = tool_properties(server, tool)
    texts = [tool, server.tool_descriptions.get(tool, ""), *(p for p in params if p in known)]
    return any(re.search(r"xml|soap|xslt", str(text), re.IGNORECASE) for text in texts)


def _finding(server: MCPServer, tool: str, label: str, proof: str) -> Vulnerability:
    return Vulnerability.create(
        id="MCP-INJ-007",
        title=f"XML External Entity (XXE) Injection ({label})",
        description=(
            f"The tool '{tool}' on {server.url} is vulnerable to XXE "
            f"injection via {label}. The XML parser evaluated an "
            "entity reference, allowing arbitrary file reads and potential "
            "SSRF. Any data accessible to the server process can be exfiltrated."
        ),
        severity=Severity.CRITICAL,
        category="Injection",
        remediation=(
            "Fix XXE vulnerabilities:\n"
            "- Disable external entity processing in the XML parser\n"
            "  Python lxml: use resolve_entities=False\n"
            "  Java: factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)\n"
            "  .NET: XmlReaderSettings.DtdProcessing = DtdProcessing.Prohibit\n"
            "- Use a data format that doesn't support entity expansion (JSON)\n"
            "- If XML is required, validate against a strict schema before parsing\n"
            "- Never pass raw user-controlled XML to the parser"
        ),
        evidence=[f"Vulnerable tool: {tool}", f"Attack type: {label}", proof],
        affected_component=f"Tool: {tool}",
        cwe_id="CWE-611",
        cvss_score=9.1,
    )


async def _probe_tool(
    server: MCPServer, tool: str, params: List[str], listener: Optional[Listener]
) -> Tuple[Optional[Vulnerability], str]:
    """Returns a finding, or else why there is no verdict ("" when the tool held)."""

    async def parse(document: str) -> Optional[Tuple[bool, str]]:
        """(failed, reply), or None if there was no answer (recorded by mcp_post)."""
        request = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": tool, "arguments": tool_arguments(server, tool, document, params)},
            "id": 1,
        }
        try:
            status, text, _headers = await mcp_post(server, request, timeout=6.0)
        except Exception as e:
            logger.debug(f"XXE probe error for {tool}: {e}")
            return None
        return call_failed(status, text), text

    replies = []
    for label, payload, confirmation in _XXE_PAYLOADS:
        reply = await parse(payload)
        if reply and confirmation in strip_echo(reply[1], payload):
            return _finding(server, tool, label, "Confirmation: entity output found in response"), ""
        replies.append(reply)

    if listener:
        await parse(
            f'<?xml version="1.0"?><!DOCTYPE test [<!ENTITY xxe SYSTEM "{listener.url}">]>'
            "<test>&xxe;</test>"
        )
        if await listener.was_asked():
            return _finding(
                server, tool, "external entity fetched",
                "The parser requested the entity from a listener on this machine"), ""

    with_entity = replies[0]
    if with_entity is None or not _surely_takes_xml(server, tool, params):
        return None, ""
    plain = await parse(_PLAIN)
    if plain is None:
        return None, ""
    if plain[0]:
        return None, "fails even with plain XML"
    refuses_entities = with_entity[0] or _REFUSAL.search(with_entity[1])
    shows_reference = re.search(r"&(?:amp;)?xxe;", with_entity[1])
    shows_text = _PLAIN_TEXT in strip_echo(plain[1], _PLAIN)
    if refuses_entities or shows_reference or shows_text:
        return None, ""
    return None, "accepts entities and does not show what it makes of them"


async def check_xxe(server: MCPServer) -> List[Vulnerability]:
    """Check for XXE vulnerabilities in tools that accept XML input."""
    tools = {}
    for tool in server.tools:
        params = _xml_params_for_tool(server, tool)
        # Heuristic fallback: tool name itself suggests XML processing
        if not params and any(
            kw in tool.lower() for kw in ("xml", "parse", "soap", "xslt", "transform")
        ):
            params = ["xml", "content", "body", "data"]
        if params and tool_arguments(server, tool, "", params) is not None:
            tools[tool] = params

    async def probe(tool: str) -> Tuple[Optional[Vulnerability], str]:
        async with listening(server) as listener:
            return await _probe_tool(server, tool, tools[tool], listener)

    return await judge_tools(tools, probe)
