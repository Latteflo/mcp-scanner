"""
Server-Side Request Forgery (SSRF) Check

MCP-SSRF-001  SSRF via Tool URL Parameters
  Tools that accept URL, URI, or endpoint parameters and fetch them server-side
  without validation allow attackers to pivot to internal services, cloud metadata
  endpoints (AWS/GCP/Azure IMDSv1), and localhost.

Strategy:
  1. Identify tools whose JSON Schema includes string parameters named url, uri,
     endpoint, link, href, src, or similar.
  2. Send probes to internal/metadata targets. We cannot confirm a full SSRF hit
     without an out-of-band callback server, so we use two detection heuristics:
       a) The response body contains content that only an internal service returns
          (AWS metadata keys, localhost headers, etc.).
       b) The error message leaks internal network topology (e.g. "Connection
          refused to 169.254.169.254" — meaning the server tried to connect).
  3. We report MEDIUM when URL params exist with no apparent allowlist and HIGH
     when the probe response confirms the server made the outbound request.
"""

import re
import sys
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).parent.parent))
from models import Vulnerability, Severity, MCPServer
from checks.ai_specific import MENTIONS_WEB
from utils import mcp_post, strip_echo, tool_arguments
from utils.listener import Listener, listening
from utils.logger import get_logger
from utils.probe import judge_tools, tool_properties

logger = get_logger("ssrf")

# Parameter names that commonly accept URLs.
_URL_PARAM_NAMES = {
    "url", "uri", "endpoint", "link", "href", "src", "source",
    "target", "destination", "redirect", "callback", "webhook",
    "fetch", "request", "proxy",
}

# Probes targeting internal addresses / cloud metadata.
_SSRF_PROBES = [
    "http://169.254.169.254/latest/meta-data/",   # AWS IMDSv1
    "http://metadata.google.internal/computeMetadata/v1/",  # GCP
    "http://127.0.0.1/",
    "http://localhost/",
    "http://[::1]/",
]

# Strings that only appear if the server actually fetched the internal target. None may
# be part of a probe: servers repeat addresses in errors, sometimes slightly changed.
_SSRF_HIT_INDICATORS = [
    # AWS IMDSv1 metadata response fields
    "ami-id",
    "instance-id",
    "instance-type",
    "security-credentials",
]

# Strings in error messages that reveal the server attempted the connection
# (i.e. the request left the process, even if it was refused). The address itself
# is no evidence: a server that blocks the request may well name what it blocked.
_SSRF_ATTEMPT_INDICATORS = [
    "connection refused",
    "connection timed out",
    "no route to host",
    "network is unreachable",
]


def _url_params_for_tool(server: MCPServer, tool_name: str) -> list[str]:
    """Return parameter names that look like URL inputs for the given tool."""
    schemas = getattr(server, "tool_schemas", {}) or {}
    schema = schemas.get(tool_name, {})
    props = schema.get("properties") or schema.get("inputSchema", {}).get("properties") or {}
    return [p for p in props if p.lower() in _URL_PARAM_NAMES]


# Parameters that hold a URL whatever the tool; the other names need a hint.
_CLEAR_URL_PARAMS = {"url", "uri", "link", "href", "endpoint", "webhook", "callback", "proxy"}

# How a tool says that it will not fetch an address. Not "only https is supported":
# that leaves internal https addresses open.
_REFUSAL = re.compile(
    r"not (?:an? )?(?:allowed|permitted|public)|blocked|refus(?:ed|es|ing) to|forbidden|denied|disallowed"
    r"|allow-?list|whitelist|only (?:public|allowed)"
    r"|(?:private|internal|reserved|loopback|local) (?:address|network|host|ip)"
    r"|(?:invalid|unsafe) (?:url|uri|host|address)",
    re.IGNORECASE,
)

# One of the probes is a name that exists only inside Google's cloud. Elsewhere the
# lookup fails, which says nothing about what the tool allows.
_UNKNOWN_NAME = re.compile(
    r"resolv|getaddrinfo|enotfound|eai_again|name or service not known|no such host|dns",
    re.IGNORECASE,
)


def _surely_takes_url(server: MCPServer, tool: str, params: List[str]) -> bool:
    """Whether silence of this tool is worth a remark."""
    props = tool_properties(server, tool)
    if not props:
        return any(word in tool.lower() for word in ("fetch", "browse", "http", "url"))
    for param in params:
        details = props.get(param)
        about = details.get("description", "") if isinstance(details, dict) else ""
        hints = (tool.replace("_", " "), server.tool_descriptions.get(tool, ""), about)
        if param in props and (
            param.lower() in _CLEAR_URL_PARAMS or any(MENTIONS_WEB.search(str(h)) for h in hints)
        ):
            return True
    return False


def _finding(
    server: MCPServer, tool: str, probe: str, severity: Severity, title: str, what: str, proof: str
) -> Vulnerability:
    return Vulnerability.create(
        id="MCP-SSRF-001",
        title=f"Server-Side Request Forgery (SSRF) {title}",
        description=f"The tool '{tool}' on {server.url} {what}",
        severity=severity,
        category="SSRF",
        remediation=(
            "Prevent SSRF:\n"
            "- Validate and allowlist permitted URL schemes and hosts\n"
            "- Block requests to loopback, RFC-1918 and link-local addresses\n"
            "- Block access to cloud metadata endpoints (169.254.169.254, etc.)\n"
            "- Use a dedicated egress proxy that enforces an allowlist\n"
            "- Never return raw HTTP responses from internal fetches to callers\n"
            "- Sanitize error messages to avoid leaking internal topology"
        ),
        evidence=[f"Vulnerable tool: {tool}", f"SSRF probe: {probe}", proof],
        affected_component=f"Tool: {tool}",
        cwe_id="CWE-918",
        cvss_score=9.3 if severity == Severity.CRITICAL else 7.5,
    )


async def _probe_tool(
    server: MCPServer, tool: str, params: List[str], listener: Optional[Listener]
) -> Tuple[Optional[Vulnerability], str]:
    """Returns a finding, or else why there is no verdict ("" when the tool held)."""

    async def fetch(url: str) -> Optional[str]:
        request = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": tool, "arguments": tool_arguments(server, tool, url, params)},
            "id": 1,
        }
        try:
            _status, text, _headers = await mcp_post(server, request, timeout=6.0)
        except Exception as e:  # recorded by mcp_post
            logger.debug(f"Error probing {tool} with {url}: {e}")
            return None
        return strip_echo(text, url)

    if listener:
        reply = await fetch(listener.url)
        if reply and listener.proof in reply:
            return _finding(
                server, tool, listener.url, Severity.CRITICAL, "Confirmed",
                "fetched a page from a loopback address and returned its content. An attacker can "
                "use this to read internal services and cloud instance metadata.",
                "The reply contains a random text that only our local page holds"), ""
        if await listener.was_asked():
            return _finding(
                server, tool, listener.url, Severity.HIGH, "Confirmed",
                "requested a page from a loopback address. It does not show the content, but an "
                "attacker can use it to reach and trigger internal services.",
                "The request arrived at a listener on this machine"), ""

    replies = []
    for probe in _SSRF_PROBES:
        reply = await fetch(probe)
        if reply is None:
            continue
        replies.append(reply)
        text = reply.lower()
        # Confirmed: server returned content from the internal target.
        if any(ind in text for ind in _SSRF_HIT_INDICATORS):
            return _finding(
                server, tool, probe, Severity.CRITICAL, "Confirmed",
                f"fetched an internal/metadata URL ({probe}) and returned its content. An attacker "
                "can use this to access cloud instance metadata, internal services, and may be "
                "able to exfiltrate credentials or pivot to the internal network.",
                "Internal/metadata content detected in response"), ""
        # Likely: error message reveals the server attempted the connection.
        if any(ind in text for ind in _SSRF_ATTEMPT_INDICATORS):
            return _finding(
                server, tool, probe, Severity.HIGH, "Risk Detected",
                f"appears to have attempted an outbound connection to an internal address ({probe}). "
                "The error response reveals that the server-side fetch was initiated, indicating "
                "an SSRF vector even though the target was unreachable.",
                "The error response shows a connection attempt"), ""

    telling = [r for r in replies if _REFUSAL.search(r) or not _UNKNOWN_NAME.search(r)]
    refused = bool(telling) and all(_REFUSAL.search(reply) for reply in telling)
    if refused or not replies or not _surely_takes_url(server, tool, params):
        return None, ""
    return None, "does not say whether it fetched internal addresses"


async def check_ssrf(server: MCPServer) -> List[Vulnerability]:
    """Check for SSRF vulnerabilities in MCP tool URL parameters."""
    tools = {}
    for tool in server.tools:
        params = _url_params_for_tool(server, tool)
        # Fall back to heuristic name-matching when schema is unavailable.
        if not params and any(
            kw in tool.lower()
            for kw in ("fetch", "request", "browse", "http", "url", "proxy", "webhook")
        ):
            params = ["url"]
        if params and tool_arguments(server, tool, "", params) is not None:
            tools[tool] = params
    if not tools:
        return []
    # One listener per tool, so that a late request is not blamed on the next one.
    async def probe(tool: str) -> Tuple[Optional[Vulnerability], str]:
        async with listening(server) as listener:
            return await _probe_tool(server, tool, tools[tool], listener)

    return await judge_tools(tools, probe)
