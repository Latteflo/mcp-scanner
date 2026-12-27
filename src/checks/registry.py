"""
The list of security checks, in the order they run.

Everything that needs to know which checks exist reads this list: the analyzer,
the dashboard, the reports and ``mcp-scanner checks``. Add a check here and it
appears in all of them.
"""

import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, List

sys.path.insert(0, str(Path(__file__).parent.parent))
from models import MCPServer, Vulnerability

from .ai_specific import (
    check_indirect_injection_risk,
    check_overpermissive_schema,
    check_tool_poisoning,
)
from .capability_exposure import check_capability_exposure
from .confused_deputy import check_confused_deputy
from .cors import check_cors_misconfiguration
from .debug_endpoints import check_debug_endpoints
from .error_disclosure import check_error_disclosure
from .headers import check_security_headers
from .injection import check_command_injection, check_path_traversal, check_sql_injection
from .jwt_auth import check_jwt_auth
from .oauth_scope import check_oauth_scope
from .posture import (
    check_authentication,
    check_configuration,
    check_encryption,
    check_tools_exposure,
)
from .prompt_leakage import check_prompt_leakage
from .protocol_version import check_protocol_version
from .rate_limiting import check_rate_limiting
from .redos import check_redos
from .resource_traversal import check_resource_traversal
from .ssrf import check_ssrf
from .tls import check_tls
from .tool_dos import check_tool_dos
from .xxe import check_xxe


@dataclass(frozen=True)
class Check:
    """One security check and what it takes to run it."""

    key: str
    title: str
    ids: tuple[str, ...]
    severity: str
    run: Callable[[MCPServer], Awaitable[Any]]
    #: Works on the tool list, so it means nothing without one.
    needs_tools: bool = False
    #: Can reach a verdict without sending requests of its own.
    static: bool = False
    #: About HTTP or about who can reach the server over a network, so it says
    #: nothing about a server that its user starts locally.
    network_only: bool = False


@dataclass
class CheckResult:
    """
    What came of one check.

    finding  It found at least one problem.
    passed   It tested everything it set out to test and found nothing.
    skipped  It did not apply, or part of it needed something it did not have.
    error    Requests failed, so there is no verdict.
    """

    key: str
    title: str
    ids: tuple[str, ...]
    status: str
    reason: str = ""
    findings: List[Vulnerability] = field(default_factory=list)
    #: It would apply here, but could not be carried out in full.
    incomplete: bool = False
    #: Requests failed, whether or not others led to a finding.
    failed: bool = False

    def to_dict(self) -> dict:
        return {
            "check": self.key,
            "title": self.title,
            "ids": list(self.ids),
            "status": self.status,
            "reason": self.reason,
            "incomplete": self.incomplete,
            "findings": [v.id for v in self.findings],
        }


CHECKS: List[Check] = [
    Check("authentication", "Missing authentication", ("MCP-AUTH-001",), "CRITICAL",
          check_authentication, static=True, network_only=True),
    Check("encryption", "Unencrypted transport", ("MCP-CRYPTO-001",), "HIGH",
          check_encryption, static=True, network_only=True),
    Check("tool-exposure", "Sensitive tool exposure", ("MCP-AUTHZ-001",), "CRITICAL",
          check_tools_exposure, needs_tools=True, static=True, network_only=True),
    Check("configuration", "Default port and version disclosure",
          ("MCP-CONFIG-001", "MCP-INFO-001"), "LOW",
          check_configuration, static=True, network_only=True),
    Check("capabilities", "Dangerous capability exposure", ("MCP-CAP-001",), "HIGH",
          check_capability_exposure, static=True),
    Check("tool-poisoning", "Tool description poisoning", ("MCP-AI-001",), "HIGH",
          check_tool_poisoning, needs_tools=True, static=True),
    Check("schema", "Over-permissive tool schema", ("MCP-AI-002",), "MEDIUM",
          check_overpermissive_schema, needs_tools=True, static=True),
    Check("indirect-injection", "Indirect prompt injection", ("MCP-AI-003",), "HIGH",
          check_indirect_injection_risk, needs_tools=True, static=True),
    Check("tls", "TLS version and certificate", ("MCP-TLS-001", "MCP-TLS-002"), "HIGH",
          check_tls, static=True, network_only=True),
    Check("cors", "CORS misconfiguration", ("MCP-CORS-001", "MCP-CORS-002", "MCP-CORS-003"),
          "HIGH", check_cors_misconfiguration, network_only=True),
    Check("headers", "Missing security headers", ("MCP-HDR-001",), "LOW",
          check_security_headers, network_only=True),
    Check("debug-endpoints", "Debug endpoint exposure", ("MCP-DEBUG-001",), "MEDIUM",
          check_debug_endpoints, network_only=True),
    Check("error-disclosure", "Verbose error disclosure", ("MCP-ERR-001",), "MEDIUM",
          check_error_disclosure),
    Check("protocol-version", "Protocol version not enforced", ("MCP-PROTO-001",), "LOW",
          check_protocol_version),
    Check("jwt", "JWT authentication bypass", ("MCP-JWT-001",), "CRITICAL",
          check_jwt_auth, network_only=True),
    Check("oauth-scope", "OAuth scope bypass", ("MCP-OAUTH-001",), "HIGH",
          check_oauth_scope, network_only=True),
    Check("sql-injection", "SQL injection", ("MCP-INJ-001",), "CRITICAL",
          check_sql_injection, needs_tools=True),
    Check("command-injection", "Command injection", ("MCP-INJ-003",), "CRITICAL",
          check_command_injection, needs_tools=True),
    Check("path-traversal", "Path traversal in tools", ("MCP-INJ-005",), "CRITICAL",
          check_path_traversal, needs_tools=True),
    Check("xxe", "XML external entities", ("MCP-INJ-007",), "CRITICAL",
          check_xxe, needs_tools=True),
    Check("resource-traversal", "Path traversal in resource URIs", ("MCP-RES-001",),
          "CRITICAL", check_resource_traversal),
    Check("ssrf", "Server-side request forgery", ("MCP-SSRF-001",), "HIGH",
          check_ssrf, needs_tools=True),
    Check("prompt-leakage", "System prompt leakage", ("MCP-AI-004",), "HIGH",
          check_prompt_leakage, needs_tools=True, static=True),
    Check("tool-chaining", "Confused deputy / tool chaining", ("MCP-AI-005",), "HIGH",
          check_confused_deputy, needs_tools=True, static=True),
    Check("tool-output", "Unbounded tool output", ("MCP-DOS-001",), "MEDIUM",
          check_tool_dos, needs_tools=True),
    # Last, because they can leave the server throttling us or briefly busy.
    Check("rate-limiting", "No rate limiting", ("MCP-RATE-001", "MCP-RATE-002"), "HIGH",
          check_rate_limiting, network_only=True),
    Check("redos", "ReDoS via schema regex", ("MCP-DOS-002",), "HIGH",
          check_redos, needs_tools=True, static=True),
]
