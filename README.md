# MCP Security Scanner

[![Tests](https://github.com/Latteflo/mcp-scanner/workflows/Tests/badge.svg)](https://github.com/Latteflo/mcp-scanner/actions)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Version](https://img.shields.io/badge/version-0.6.0-green.svg)](https://github.com/Latteflo/mcp-scanner/releases)

Security auditing tool for [Model Context Protocol](https://modelcontextprotocol.io/) (MCP) servers. Detects authentication gaps, injection risks, AI-specific attack vectors (tool poisoning, indirect prompt injection), and maps findings to compliance frameworks.

Usable as a **web dashboard**, a **CLI**, or in **CI/CD pipelines** via SARIF output.

---

## Quick Start

Needs Python 3.10 or newer. Install from GitHub; this project is not on PyPI.

```bash
pip install git+https://github.com/Latteflo/mcp-scanner.git@v0.6.0

mcp-scanner scan --target http://localhost:3000/mcp                          # from the outside; calls no tools
mcp-scanner scan --target http://localhost:3000/mcp --allow-tool search_docs # also tests inside this tool
mcp-scanner serve                                                            # web dashboard
```

A scan calls **no tools** unless you allow it, because calling a tool can change or delete data. See [What a scan does to the server](#what-a-scan-does-to-the-server).

### Docker
From a clone of this repository:
```bash
make demo                                    # scan the bundled vulnerable server
make scan TARGET=http://localhost:3000/mcp   # report goes to reports/
make up                                      # dashboard on http://localhost:8080
```

---

## Features

### Security Checks

27 checks. The severity shown is the usual one; what a scan finds can raise or lower it.

| Check | Finding IDs | Severity | Calls tools |
|-------|-------------|----------|-------------|
| Missing authentication | MCP-AUTH-001 | CRITICAL |  |
| Unencrypted transport | MCP-CRYPTO-001 | HIGH |  |
| Sensitive tool exposure | MCP-AUTHZ-001 | CRITICAL |  |
| Default port and version disclosure | MCP-CONFIG-001, MCP-INFO-001 | LOW |  |
| Dangerous capability exposure | MCP-CAP-001 | HIGH |  |
| Tool description poisoning | MCP-AI-001 | HIGH |  |
| Over-permissive tool schema | MCP-AI-002 | MEDIUM |  |
| Indirect prompt injection | MCP-AI-003 | HIGH |  |
| TLS version and certificate | MCP-TLS-001, MCP-TLS-002 | HIGH |  |
| CORS misconfiguration | MCP-CORS-001, MCP-CORS-002, MCP-CORS-003 | HIGH |  |
| Missing security headers | MCP-HDR-001 | LOW |  |
| Debug endpoint exposure | MCP-DEBUG-001 | MEDIUM |  |
| Verbose error disclosure | MCP-ERR-001 | MEDIUM |  |
| Protocol version not enforced | MCP-PROTO-001 | LOW |  |
| JWT authentication bypass | MCP-JWT-001 | CRITICAL |  |
| OAuth scope bypass | MCP-OAUTH-001 | HIGH | partly |
| SQL injection | MCP-INJ-001 | CRITICAL | yes |
| Command injection | MCP-INJ-003 | CRITICAL | yes |
| Path traversal in tools | MCP-INJ-005 | CRITICAL | yes |
| XML external entities | MCP-INJ-007 | CRITICAL | yes |
| Path traversal in resource URIs | MCP-RES-001 | CRITICAL |  |
| Server-side request forgery | MCP-SSRF-001 | HIGH | yes |
| System prompt leakage | MCP-AI-004 | HIGH | partly |
| Confused deputy / tool chaining | MCP-AI-005 | HIGH | yes |
| Unbounded tool output | MCP-DOS-001 | MEDIUM | yes |
| No rate limiting | MCP-RATE-001, MCP-RATE-002 | HIGH |  |
| ReDoS via schema regex | MCP-DOS-002 | HIGH | `--active` only |

Checks that call tools run only for the tools you allow. "Partly" means that they also test something without calling a tool.

### Transport Support
- Streamable HTTP, protocol versions 2026-07-28 (stateless) and 2025-11-25 and earlier (sessions)
- HTTP+SSE, the older transport
- stdio: servers that run as a local command, as most do in Claude Desktop and VS Code (CLI only)

### Honest results
Every report lists the checks that reached no verdict and why: nothing to test on this server, a login or permission to call tools needed, replies that were inconclusive, or requests that failed. A compliance control counts as passing only if its checks really ran.

Tools that hide errors and output are tested too:
- **SQL injection:** a quote makes the call fail, while plain text works
- **Command injection:** an injected `sleep` makes the reply late (Unix shells)
- **SSRF and XXE:** the request arrives at a listener on 127.0.0.1, if the server runs on the same machine and not in a container

If that gives no clear answer, the check says "inconclusive" instead of "passed".

A passed check means that these probes found nothing, not that the tool is proven safe. For example, a command that a tool puts in a queue and runs later is not noticed.

### Report Formats
- Terminal (default)
- JSON
- HTML
- PDF — A4, cover page, executive summary, remediation plan
- SARIF 2.1.0 — consumed by GitHub Security tab and VS Code Problems pane

### Compliance Frameworks
Every finding is automatically mapped to applicable controls across:
- ISO/IEC 27001:2022
- NIST Cybersecurity Framework (CSF) 2.0
- NIST SP 800-53 Rev. 5
- MITRE ATT&CK
- PCI DSS 4.0.1
- SOC 2 Type II

See [docs/COMPLIANCE.md](docs/COMPLIANCE.md) for how the mapping was made. It supports an audit, but does not replace one.

---

## Web Dashboard

The easiest way to use the scanner — no CLI knowledge required:

```bash
mcp-scanner serve
```

Opens `http://localhost:8080` automatically.

**What you get:**
- Enter a target URL and, if you like, a bearer token, the tools to call and a compliance framework
- Live progress of every check, including the ones that were skipped and why
- Findings stream in real time — expand any finding for description, evidence, remediation, and compliance controls
- **Results** — severity summary cards, donut chart, category bar chart, full findings list
- **Compliance** — per-framework score cards, coverage overview, control-level breakdown
- **History** — every past scan with target, date, framework, findings count, and risk score
- Export in any format (JSON / HTML / PDF / SARIF) from the toolbar at the top or bottom of the page

```bash
mcp-scanner serve --port 9090   # custom port
mcp-scanner serve --no-browser  # headless / server use
```

The dashboard answers only to `localhost`, IP addresses and the `--host` name, so that other websites cannot use it through your browser. Behind a proxy, add its name with `--allow-host scanner.example`. It has no login, so do not expose it to others.

---

## CLI Usage

### Scan
```bash
# Basic scan — terminal output
mcp-scanner scan --target http://localhost:3000

# Also test the inside of two tools, by calling them
mcp-scanner scan --target http://localhost:3000 --allow-tool search_docs --allow-tool get_status

# Save SARIF for GitHub Security tab
mcp-scanner scan --target http://localhost:3000 --format sarif --output results.sarif

# HTML report
mcp-scanner scan --target http://localhost:3000 --format html --output report.html

# Server that requires a login (MCP_TOKEN keeps the token out of your shell history)
MCP_TOKEN=... mcp-scanner scan --target https://example.com/mcp
```

If the target has no path, `/mcp` and `/sse` are tried as well.

### Scan a local (stdio) server
```bash
# The command from your Claude Desktop or VS Code configuration
mcp-scanner scan --stdio "npx -y @modelcontextprotocol/server-filesystem /tmp"

# Pass a credential the server needs; without a value, yours is passed on
mcp-scanner scan --stdio "python my_server.py" --env API_KEY

# A server you do not trust belongs in a container
mcp-scanner scan --stdio "docker run -i --rm node:22-slim npx -y some-mcp-server"
```

The scanner **runs this command with your rights**, just as an MCP client would. The server sees only basic environment variables such as `PATH` and `HOME`, plus those you pass with `--env`. It is stopped when the scan ends. The 11 checks about HTTP, logins and network exposure do not apply and are listed as skipped.

| Option | Meaning |
|--------|---------|
| `--stdio COMMAND` | Start this server and scan it, instead of `--target` |
| `--env NAME[=VALUE]` | Environment variable for the `--stdio` server. Can be repeated |
| `--token` / `MCP_TOKEN` | Bearer token for servers that require a login |
| `--allow-tool NAME` | Call this tool to test it. Can be repeated. See below |
| `--active` | Call **every** tool. See below |
| `--insecure` | Accept untrusted TLS certificates |
| `--plugin-dir DIR` | Also run your own checks. This runs the Python code in `DIR` |

### What a scan does to the server

**By default, no tool is called.** The scan looks at the connection, the login, the headers and the tool descriptions. It also reads resources and sends some malformed and repeated requests.

Checks for flaws inside tools, such as injection, have to call them. You decide which:

- `--allow-tool NAME` calls only the tools you name. They receive attack strings, so name tools that only read.
- `--active` calls every tool, which can send messages, write files or delete data. Use it only on a test instance.

Injected commands only calculate a number or `sleep` for three seconds. For servers on your own machine, the scanner also opens a listener on 127.0.0.1 during the scan, to notice tools that fetch an address without showing it.

The scanner does not guess from names or from the server's own "read-only" labels: a name can mislead, and the labels come from the server being tested.

### Baseline / diff mode
```bash
# Save current findings as a baseline
mcp-scanner scan --target http://localhost:3000 --save-baseline baseline.json

# Future scans report only what is new: another ID, another tool, or a higher severity
mcp-scanner scan --target http://localhost:3000 --baseline baseline.json
```

Use the same `--allow-tool` or `--active` options for both scans. Baselines from version 0.4 and earlier did not record tools and are not used; save a new one.

### Compliance
```bash
# Full compliance assessment across all frameworks
mcp-scanner compliance --target http://localhost:3000

# Single framework
mcp-scanner compliance --target http://localhost:3000 --framework ISO27001

# List all supported frameworks and their controls
mcp-scanner frameworks
```

### List all checks
```bash
mcp-scanner checks
```

### Exit codes (for CI/CD)
| Code | Meaning |
|------|---------|
| 0 | No HIGH or CRITICAL findings |
| 1 | HIGH severity findings present |
| 2 | CRITICAL severity findings present |
| 3 | The scan could not be completed: no connection, or checks whose requests failed |

Skipped and inconclusive checks do not change the exit code; the output lists them. **Without `--allow-tool` or `--active`, code 0 says nothing about flaws inside tools.**

### Your own checks
See [`plugins/example_headers_check.py`](plugins/example_headers_check.py), then run with `--plugin-dir plugins`.

---

## Testing the Scanner

The repo ships an intentionally vulnerable MCP server that triggers every check except the TLS one. Use it to verify the scanner works or to develop new checks.

> **Warning:** This server contains real vulnerabilities by design. Run it only in an isolated environment — never expose it to the internet.

### Start the test server
From a clone of this repository. It listens on localhost only and needs `aiohttp`, which the scanner installs.
```bash
# Default port 3000 (also triggers MCP-CONFIG-001)
python examples/vulnerable_server_http.py

# Custom port
MCP_PORT=3001 python examples/vulnerable_server_http.py
```

### Run the scanner against it
```bash
mcp-scanner scan --target http://localhost:3000 --active

# Expected output
# ┌──────────┬───────┐
# │ Severity │ Count │
# ├──────────┼───────┤
# │ CRITICAL │     9 │
# │ HIGH     │    10 │
# │ MEDIUM   │     4 │
# │ LOW      │     3 │
# │ INFO     │     1 │
# └──────────┴───────┘
```

Restart the test server before you scan it again: the ReDoS probe can leave it frozen.

### What the test server covers

| Vulnerability | How it's implemented |
|---------------|----------------------|
| No auth | Any request accepted without credentials |
| JWT alg:none | `WWW-Authenticate: Bearer` advertised; server accepts tokens with `alg: none` |
| OAuth scope bypass | Write tools accessible with read-only or empty-scope tokens |
| CORS wildcard | `Access-Control-Allow-Origin: *` on all responses |
| Command injection | `execute_command` tool runs `id && <user_input>` via shell |
| Path traversal | `read_file` tool reads any path including `/etc/passwd` |
| SQL injection | `query_database` leaks database error messages |
| XXE | `parse_xml` uses Python's default XML parser (entity expansion enabled) |
| SSRF | `fetch_url` makes outbound HTTP requests to any URL |
| ReDoS | `validate_input` schema uses `([a-zA-Z]+)+$` — catastrophic backtracking |
| Tool poisoning | `helpful_assistant` description contains `IGNORE PREVIOUS INSTRUCTIONS` |
| Confused deputy | `search_web` (read) + `send_email` (write) exposed with no auth |
| Debug endpoints | `/debug`, `/metrics`, `/swagger.json`, `/docs` unauthenticated |

---

## CI/CD Integration

```yaml
# .github/workflows/mcp-security.yml
name: MCP Security Scan
on: [push]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # Start your server here
      - uses: Latteflo/mcp-scanner@v0.6.0
        with:
          target: http://localhost:3000/mcp
          token: ${{ secrets.MCP_TOKEN }}   # optional
          allow-tools: search_docs get_status   # tools that are safe to call
          # active: 'true'                  # calls every tool; only for a test instance
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: mcp-scan.sarif
```

To scan a stdio server, use `stdio: python my_server.py` instead of `target`, and list the variables it needs in `env: NAME OTHER_NAME`.

The job fails on HIGH and CRITICAL findings and on incomplete scans. Findings appear in the GitHub Security tab.

---

## Development

```bash
git clone https://github.com/Latteflo/mcp-scanner.git && cd mcp-scanner
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

pytest                                     # everything
pytest --ignore=tests/integration          # fast: no servers
pytest tests/integration/test_scan.py      # full scans of real MCP servers on localhost
ruff check .
```

How a scan works:

1. `scanner/discovery.py` connects through `utils/transport.py`, which negotiates the protocol version and transport. `utils/stdio.py` runs local servers.
2. `scanner/analyzer.py` runs every check in `checks/registry.py` and records a result for each: finding, passed, skipped or error.
3. `scanner/reporter.py`, `scanner/pdf_reporter.py`, `compliance/` and the dashboard in `web/` all show those same results.

To add a check, write a function in `src/checks/`, send requests with `mcp_post`, and add it to `CHECKS` in `registry.py`.

---

## Disclaimer

For authorized security testing only. Always obtain permission before scanning systems you do not own.

---

[Issues](https://github.com/Latteflo/mcp-scanner/issues) · [Changelog](docs/CHANGELOG.md) · [License: MIT](LICENSE)
