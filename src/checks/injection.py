"""
Input Validation and Injection Attack Checks
Tests for SQL injection, command injection, and path traversal
"""

import re
import sys
import time
from pathlib import Path
from typing import List, Optional, Tuple

# Fix imports
sys.path.insert(0, str(Path(__file__).parent.parent))
from models import Vulnerability, Severity, MCPServer
from utils import looks_mutating, looks_reading, mcp_post, strip_echo, tool_arguments
from utils.logger import get_logger
from utils.probe import judge_tools, record_withheld
from utils.transport import call_failed

logger = get_logger("injection")


_SQL_TOOL_WORDS = ("sql", "query", "database", "select")

# Error text that only a database produces.
_SQL_ERROR = re.compile(
    r"""sql\ syntax | sqlstate | \bora-\d{5}\b | pg::syntaxerror
      | syntax\ error\ at\ or\ near                       # PostgreSQL
      | near\ \\*"[^"]*":\ syntax\ error                  # SQLite
      | unclosed\ quotation | unterminated\ quoted\ string
      | quoted\ string\ not\ properly\ terminated""",
    re.IGNORECASE | re.VERBOSE,
)
# Other parsers say this too, so it counts only if a harmless word does not cause it.
_PARSER_ERROR = re.compile(r"syntax error|unrecognized token", re.IGNORECASE)
# Search languages, where a stray quote is a mistake but not an injection.
_SEARCH_ERROR = re.compile(r"fts5|tsquery", re.IGNORECASE)

# Nothing here is valid SQL, because a payload that runs could also delete. In
# particular no "OR 1=1", which would widen an UPDATE or DELETE.
_HARMLESS = "mcpscanner"
_UNBALANCED = ("mcpscanner'", "mcpscanner\"'")
#: Inside a quoted SQL string, two quotes are one literal quote, so this is valid again.
_BALANCED = "mcpscanner''"


async def _ask(server: MCPServer, tool: str, value: str) -> Tuple[bool, str]:
    """Call a tool; returns whether the call failed, and the reply without our own text."""
    arguments = tool_arguments(server, tool, value, ("query", "sql", "input", "search"))
    request = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
        "id": 1,
    }
    status, text, _ = await mcp_post(server, request, timeout=5.0)
    return call_failed(status, text), strip_echo(text, value)


def _sql_finding(server: MCPServer, tool: str, payload: str, shown: bool) -> Vulnerability:
    if shown:
        title = "SQL Injection Vulnerability Detected"
        reason = "A database error message was returned when tested with an unbalanced quote"
        evidence = "SQL error message detected in response"
    else:
        title = "Likely SQL Injection (Errors Hidden)"
        reason = (
            "A single quote makes the call fail, while plain text and two quotes work. The "
            "server hides the error, but this is how a quote inside a SQL string behaves"
        )
        evidence = f"Fails with {payload}, works with {_HARMLESS} and {_BALANCED}"
    return Vulnerability.create(
        id="MCP-INJ-001",
        title=title,
        description=(
            f"The tool '{tool}' of the MCP server at {server.url} appears to put user input "
            f"directly into a SQL query. {reason}."
        ),
        severity=Severity.CRITICAL if shown else Severity.HIGH,
        category="Injection",
        remediation=(
            "Fix SQL injection vulnerabilities:\n"
            "- Use parameterized queries (prepared statements)\n"
            "- Never concatenate user input into SQL\n"
            "- Implement input validation and sanitization\n"
            "- Use ORM frameworks when possible\n"
            "- Apply principle of least privilege to database users\n"
            "- Use stored procedures with parameterized inputs"
        ),
        evidence=[f"Vulnerable tool: {tool}", f"Test payload: {payload}", evidence],
        affected_component=f"Tool: {tool}",
        cwe_id="CWE-89",
        cvss_score=9.8 if shown else 8.1,
    )


async def _probe_sql(server: MCPServer, tool: str) -> Tuple[Optional[Vulnerability], str]:
    """Returns a finding, or else why there is no verdict ("" when the tool held)."""
    normal_failed, normal = await _ask(server, tool, _HARMLESS)
    replies = []
    for payload in _UNBALANCED:
        failed, text = await _ask(server, tool, payload)
        if _SQL_ERROR.search(text) or (
            _PARSER_ERROR.search(text)
            and not _PARSER_ERROR.search(normal)
            and not _SEARCH_ERROR.search(text)
        ):
            return _sql_finding(server, tool, payload, shown=True), ""
        replies.append((failed, text))

    if normal_failed:
        return None, "fails even with plain text"
    if all(reply == (False, normal) for reply in replies):
        return None, ""

    # A quote makes a difference. Repeat the first call to see if anything would.
    repeated = await _ask(server, tool, _HARMLESS)
    balanced_failed, _ = await _ask(server, tool, _BALANCED)
    if replies[0][0] and not repeated[0] and not balanced_failed:
        return _sql_finding(server, tool, _UNBALANCED[0], shown=False), ""
    if repeated != (False, normal):
        return None, "answers differently every time"
    return None, "treats quotes differently without saying why"


async def check_sql_injection(server: MCPServer) -> List[Vulnerability]:
    """
    Check for SQL injection in tools whose names suggest SQL.

    Compares plain text with unbalanced quotes. A database error proves the flaw.
    Many servers hide the error, so a difference without one is followed up, and
    reported as inconclusive rather than passed when it stays unexplained.

    A name with "sql" or "query" is never enough: a tool that uses parameterised
    queries is safe.
    """
    tools = [
        tool for tool in server.tools
        if any(word in tool.lower() for word in _SQL_TOOL_WORDS)
        and tool_arguments(server, tool, _HARMLESS, ()) is not None
    ]

    async def probe(tool: str) -> Tuple[Optional[Vulnerability], str]:
        try:
            return await _probe_sql(server, tool)
        except Exception as e:  # recorded by mcp_post
            logger.debug(f"Error testing {tool}: {e}")
            return None, ""

    return await judge_tools(tools, probe)


# More specific than "run", which also matches "run_safe_query".
_COMMAND_TOOL_WORDS = ("exec", "command", "shell", "system")

# Each payload asks the shell for a product. The product itself is not in the
# payload, so it can only come back if a shell really evaluated it.
_COMMAND_PAYLOADS = (
    "test; echo $((7919*7907))",
    "test && echo $((7919*7907))",
    "$(echo $((7919*7907)))",
    "'; echo $((7919*7907)); '",
)
# The product, or the output of id(1).
_EXECUTED = re.compile(rf"{7919 * 7907}|\b[ug]id=\d+")

# For tools that hide the output: a command that runs makes the reply late.
_SLEEP_S = 3
_SLEEP_PAYLOADS = ("test; sleep {}", "test && sleep {}", "$(sleep {})", "'; sleep {}; '")


def _command_finding(server: MCPServer, tool: str, payload: str, proof: str) -> Vulnerability:
    return Vulnerability.create(
        id="MCP-INJ-003",
        title="Command Injection Vulnerability Detected",
        description=(
            f"The MCP server at {server.url} is vulnerable to command injection "
            f"in the tool '{tool}'. Injected shell commands were executed, "
            "allowing arbitrary system command execution."
        ),
        severity=Severity.CRITICAL,
        category="Injection",
        remediation=(
            "Fix command injection vulnerabilities:\n"
            "- Never pass user input directly to system commands\n"
            "- Use allowlists for permitted commands\n"
            "- Escape shell metacharacters if shell execution is required\n"
            "- Use language-specific APIs instead of shell commands\n"
            "- Implement strict input validation\n"
            "- Run with minimal privileges"
        ),
        evidence=[f"Vulnerable tool: {tool}", f"Test payload: {payload}", proof],
        affected_component=f"Tool: {tool}",
        cwe_id="CWE-78",
        cvss_score=9.8,
    )


async def _probe_command(server: MCPServer, tool: str) -> Tuple[Optional[Vulnerability], str]:
    """Returns a finding, or else why there is no verdict ("" when the tool held)."""

    async def run(command: str) -> Optional[Tuple[bool, str, float]]:
        """(failed, reply, seconds), or None if there was no answer (recorded by mcp_post)."""
        request = {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": tool_arguments(server, tool, command, ("command", "cmd", "input")),
            },
            "id": 1,
        }
        started = time.monotonic()
        try:
            status, text, _ = await mcp_post(server, request, timeout=_SLEEP_S + 7.0)
        except Exception as e:
            logger.debug(f"Error testing {tool}: {e}")
            return None
        return call_failed(status, text), text, time.monotonic() - started

    for payload in _COMMAND_PAYLOADS:
        reply = await run(payload)
        if reply and _EXECUTED.search(reply[1]):
            return _command_finding(
                server, tool, payload, "Command execution output detected in response"), ""

    normal = await run("test")
    if normal is None:
        return None, ""
    if normal[2] > _SLEEP_S / 2:
        return None, "answers too slowly to notice a delay"

    late = _SLEEP_S * 0.8
    unsteady = False
    for template in _SLEEP_PAYLOADS:
        payload = template.format(_SLEEP_S)
        reply = await run(payload)
        if reply is None or reply[2] < late:
            continue
        # Slow by chance? Then it will not follow the number we send.
        quick, again = await run(template.format(0)), await run(payload)
        if quick and again and quick[2] < _SLEEP_S / 2 and again[2] >= late:
            return _command_finding(
                server, tool, payload,
                f"The reply took {again[2]:.1f}s, and {quick[2]:.1f}s with 'sleep 0'"), ""
        unsteady = True

    if normal[0]:
        return None, "fails even with plain text"
    return None, "has reply times that vary too much" if unsteady else ""


async def check_command_injection(server: MCPServer) -> List[Vulnerability]:
    """
    Check for command injection in tools whose names suggest running commands.

    Looks for the output of an injected command and, for tools that hide it, for
    the delay of an injected ``sleep``. A name like "run_workflow" is never enough:
    we need evidence that a command ran.
    """
    tools = [
        tool for tool in server.tools
        if any(word in tool.lower() for word in _COMMAND_TOOL_WORDS)
        and tool_arguments(server, tool, "", ()) is not None
    ]
    return await judge_tools(tools, lambda tool: _probe_command(server, tool))


async def check_path_traversal(server: MCPServer) -> List[Vulnerability]:
    """
    Check for path traversal vulnerabilities in MCP tools.

    Strategy: send traversal sequences to file-access tools, then check whether
    the response contains content that could only come from a system file like
    /etc/passwd (e.g. "root:x:", "/bin/bash").

    We do NOT flag tools just because they handle files. A tool named "read_file"
    that rejects traversal sequences or restricts access to a chroot is safe.
    """
    if not server.tools:
        return []

    path_payloads = [
        "../../etc/passwd",
        "../../../etc/passwd",
        "../../../../etc/passwd",
        "../../../../../etc/passwd",
        "/etc/passwd",
        "..\\..\\windows\\system32\\config\\sam",
        "....//....//etc/passwd",
        "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    ]

    file_tool_keywords = ["file", "read", "path", "document", "download"]

    # Only tools that read. Pointing a write tool at /etc/passwd could destroy it,
    # and it would not return the content that proves the flaw.
    file_tools = [
        tool for tool in server.tools
        if any(kw in tool.lower() for kw in file_tool_keywords)
        and not looks_mutating(server, tool)
    ]
    # A name like "file_tool" does not tell. Under --active, leave those out
    # unless the user named them.
    if server.active_probing:
        for tool in list(file_tools):
            if not looks_reading(tool) and tool not in server.allowed_tools:
                record_withheld(tool)
                file_tools.remove(tool)

    if not file_tools:
        return []

    # Content that only appears if a real system file was read.
    # These are specific enough that false positives are extremely unlikely.
    system_file_indicators = [
        "root:x:",          # /etc/passwd — Linux root entry
        "/bin/bash",        # shell path in /etc/passwd
        "/bin/sh",
        "daemon:",          # other /etc/passwd entries
        "nobody:",
    ]

    found: List[Vulnerability] = []
    for tool in file_tools:
        for payload in path_payloads:
            arguments = tool_arguments(
                server, tool, payload, ("path", "file", "filename", "file_path", "filepath")
            )
            if arguments is None:
                break
            try:
                request_data = {
                    "jsonrpc": "2.0",
                    "method": "tools/call",
                    "params": {
                        "name": tool,
                        "arguments": arguments,
                    },
                    "id": 1,
                }

                status, text, _ = await mcp_post(server, request_data, timeout=5.0)

                if any(indicator in text for indicator in system_file_indicators):
                    found.append(Vulnerability.create(
                        id="MCP-INJ-005",
                        title="Path Traversal Vulnerability Detected",
                        description=(
                            f"The MCP server at {server.url} is vulnerable to path traversal "
                            f"in the tool '{tool}'. System file content was returned after "
                            "sending a directory traversal payload, allowing unauthorized "
                            "access to files outside the intended directory."
                        ),
                        severity=Severity.CRITICAL,
                        category="Injection",
                        remediation=(
                            "Fix path traversal vulnerabilities:\n"
                            "- Validate and sanitize all file paths\n"
                            "- Use allowlists of permitted directories\n"
                            "- Reject paths containing '../' or '..\\'\n"
                            "- Use canonical path resolution\n"
                            "- Implement proper access controls\n"
                            "- Restrict file access to specific directories"
                        ),
                        evidence=[
                            f"Vulnerable tool: {tool}",
                            f"Test payload: {payload}",
                            "System file content detected in response",
                        ],
                        affected_component=f"Tool: {tool}",
                        cwe_id="CWE-22",
                        cvss_score=8.6,
                    ))
                    break

            except (ConnectionError, TimeoutError) as e:
                logger.debug(f"Connection error testing {tool}: {e}")
                continue
            except Exception as e:
                logger.debug(f"Unexpected error testing {tool}: {e}")
                continue

    return found
