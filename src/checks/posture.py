"""
Checks on what discovery already knows. None of them sends a request.
"""

import sys
from pathlib import Path
from typing import List

sys.path.insert(0, str(Path(__file__).parent.parent))
from models import MCPServer, Severity, Vulnerability


async def check_authentication(server: MCPServer) -> List[Vulnerability]:
    """Check for authentication issues"""
    found: List[Vulnerability] = []

    if not server.has_authentication:
        vuln = Vulnerability.create(
            id="MCP-AUTH-001",
            title="Missing Authentication",
            description=(
                f"The MCP server at {server.url} does not require authentication. "
                "Any client can connect and access all available tools and resources."
            ),
            severity=Severity.CRITICAL,
            category="Authentication",
            remediation=(
                "Implement authentication mechanism such as:\n"
                "- API keys\n"
                "- OAuth 2.0\n"
                "- Mutual TLS (mTLS)\n"
                "- JWT tokens"
            ),
            evidence=[
                f"Server URL: {server.url}",
                "Successfully connected without credentials",
                f"Available tools: {len(server.tools)}",
                f"Available resources: {len(server.resources)}"
            ],
            affected_component="MCP Server Authentication",
            cwe_id="CWE-306",
            cvss_score=9.8
        )

        found.append(vuln)

    return found


async def check_encryption(server: MCPServer) -> List[Vulnerability]:
    """Check for encryption issues"""
    found: List[Vulnerability] = []

    if not server.has_encryption:
        vuln = Vulnerability.create(
            id="MCP-CRYPTO-001",
            title="Unencrypted Connection",
            description=(
                f"The MCP server at {server.url} does not use TLS/SSL encryption. "
                "All communication is transmitted in plaintext, allowing attackers to "
                "intercept sensitive data including credentials and API responses."
            ),
            severity=Severity.HIGH,
            category="Encryption",
            remediation=(
                "Enable TLS/SSL encryption:\n"
                "- Use HTTPS instead of HTTP\n"
                "- Install valid SSL certificate\n"
                "- Configure TLS 1.2 or higher\n"
                "- Disable weak cipher suites"
            ),
            evidence=[
                f"Server URL: {server.url}",
                "Protocol: HTTP (unencrypted)",
                "Traffic can be intercepted"
            ],
            affected_component="Transport Layer",
            cwe_id="CWE-319",
            cvss_score=7.5
        )

        found.append(vuln)

    return found


async def check_tools_exposure(server: MCPServer) -> List[Vulnerability]:
    """Check for dangerous tool exposure"""
    found: List[Vulnerability] = []

    if not server.tools:
        return found

    dangerous_tools = []
    dangerous_patterns = [
        "execute", "exec", "shell", "command", "run",
        "read_file", "write_file", "delete",
        "sql", "database", "query"
    ]

    for tool in server.tools:
        tool_lower = tool.lower()
        for pattern in dangerous_patterns:
            if pattern in tool_lower:
                dangerous_tools.append(tool)
                break

    if dangerous_tools:
        vuln = Vulnerability.create(
            id="MCP-AUTHZ-001",
            title="Dangerous Tools Exposed Without Authorization",
            description=(
                f"The MCP server exposes {len(dangerous_tools)} potentially dangerous "
                f"tools without proper authorization controls. Combined with missing "
                f"authentication, these tools can be abused for system compromise."
            ),
            severity=Severity.CRITICAL if not server.has_authentication else Severity.HIGH,
            category="Authorization",
            remediation=(
                "Implement proper authorization:\n"
                "- Role-based access control (RBAC)\n"
                "- Principle of least privilege\n"
                "- Input validation for all tools\n"
                "- Audit logging for tool usage"
            ),
            evidence=[
                f"Dangerous tools found: {', '.join(dangerous_tools)}",
                f"Total tools exposed: {len(server.tools)}",
                f"Authentication required: {server.has_authentication}"
            ],
            affected_component="Tool Access Control",
            affected=dangerous_tools,
            cwe_id="CWE-285",
            cvss_score=9.1 if not server.has_authentication else 7.3
        )

        found.append(vuln)

    return found


async def check_configuration(server: MCPServer) -> List[Vulnerability]:
    """Check for configuration issues"""
    found: List[Vulnerability] = []

    default_ports = [3000, 8080, 5000]
    if server.port in default_ports:
        vuln = Vulnerability.create(
            id="MCP-CONFIG-001",
            title="Default Port Configuration",
            description=(
                f"The MCP server is running on a default port ({server.port}). "
                "This makes it easier for attackers to discover and target the server."
            ),
            severity=Severity.LOW,
            category="Configuration",
            remediation=(
                "Change to a non-standard port:\n"
                "- Use a random high port (>10000)\n"
                "- Update firewall rules accordingly\n"
                "- Document the port change"
            ),
            evidence=[
                f"Current port: {server.port}",
                "Default port detected"
            ],
            affected_component="Server Configuration"
        )

        found.append(vuln)

    if server.version:
        vuln = Vulnerability.create(
            id="MCP-INFO-001",
            title="Version Information Disclosure",
            description=(
                f"The server discloses its version ({server.version}), which can help "
                "attackers identify known vulnerabilities in that specific version."
            ),
            severity=Severity.INFO,
            category="Information Disclosure",
            remediation=(
                "Minimize information disclosure:\n"
                "- Remove or obfuscate version headers\n"
                "- Use generic error messages\n"
                "- Keep software updated regardless"
            ),
            evidence=[
                f"Disclosed version: {server.version}"
            ],
            affected_component="Server Headers"
        )

        found.append(vuln)

    return found
