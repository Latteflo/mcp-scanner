"""
MCP Protocol Version Enforcement Check

MCP-PROTO-001  Weak / Arbitrary Protocol Version Accepted

  The MCP initialize handshake includes a `protocolVersion` field that the
  server should validate. A server that accepts any version string — including
  clearly invalid ones — is not enforcing the protocol contract.

  Practical impact:
    • Future protocol versions may add security-relevant features (capability
      negotiation, required auth fields). A server that ignores version checks
      will silently skip those features when an old client connects.
    • Accepting bogus versions indicates the server's initialize handler does
      minimal validation, which is a broader code-quality / security signal.

  We test with:
    1. A clearly bogus string ("0.0.0")
    2. An ancient placeholder version ("1970-01-01")
    3. A non-version garbage value ("../../etc/passwd" — also a light injection probe)

  The specification has servers answer an unknown version with one they support.
  We report a finding only when the server repeats a bogus version back.
"""

import sys
from pathlib import Path
from typing import Optional

sys.path.insert(0, str(Path(__file__).parent.parent))
from models import Vulnerability, Severity, MCPServer
from utils import mcp_post, parse_reply
from utils.transport import initialize_request
from utils.logger import get_logger

logger = get_logger("protocol_version")

_BOGUS_VERSIONS = [
    "0.0.0",
    "1970-01-01",
    "9999-99-99",
    "../../etc/passwd",
    "",
    "invalid-version",
]


async def check_protocol_version(server: MCPServer) -> Optional[Vulnerability]:
    """Check that the server rejects unknown / bogus protocol versions."""
    accepted: list[str] = []

    for version in _BOGUS_VERSIONS:
        request = initialize_request(version)
        try:
            status, body, _headers = await mcp_post(server, request, timeout=5.0)
            # A server that does not know a version answers with one it does know.
            # Only repeating the bogus one back means that nothing was checked.
            result = parse_reply(body).get("result") or {}
            if status == 200 and result.get("protocolVersion") == version:
                accepted.append(repr(version))

        except (ConnectionError, TimeoutError) as e:
            logger.debug(f"Version probe error ({version!r}): {e}")
            continue
        except Exception as e:
            logger.debug(f"Unexpected error ({version!r}): {e}")
            continue

    if not accepted:
        return None

    return Vulnerability.create(
        id="MCP-PROTO-001",
        title="MCP Protocol Version Not Enforced",
        description=(
            f"The server at {server.url} accepted {len(accepted)} invalid protocol "
            "version(s) during the initialize handshake. A well-implemented server "
            "should answer with a version it supports instead. Accepting arbitrary versions indicates missing input validation in "
            "the handshake handler."
        ),
        severity=Severity.LOW,
        category="Configuration",
        remediation=(
            "Enforce protocol version validation:\n"
            "- Maintain an explicit allowlist of supported protocol version strings\n"
            "- Answer unknown versions with a supported one, as the specification requires\n"
            "- Log and alert on version negotiation failures to detect scanning\n"
            "- Follow the MCP specification on version negotiation behaviour"
        ),
        evidence=[
            f"Server: {server.url}",
            f"Bogus versions accepted: {', '.join(accepted)}",
        ],
        affected_component="MCP Handshake",
        cwe_id="CWE-20",
        cvss_score=3.7,
    )
