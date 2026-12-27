# API Reference

## Models

### Vulnerability
Represents a security vulnerability.
```python
from mcp_scanner.models import Vulnerability, Severity

vuln = Vulnerability.create(
    id="MCP-AUTH-001",
    title="Missing Authentication",
    description="Server lacks authentication",
    severity=Severity.CRITICAL,
    category="Authentication",
    remediation="Implement API keys or OAuth"
)
```

### MCPServer
Represents an MCP server.
```python
from mcp_scanner.models import MCPServer

server = MCPServer(
    host="localhost",
    port=3000,
    protocol="http",
    name="Test Server"
)
```

## Scanner Components

### MCPDiscovery
Discovers and fingerprints MCP servers.
```python
from mcp_scanner.scanner import MCPDiscovery

discovery = MCPDiscovery(token=None, allow_tools=["search_docs"], active=False, verify_ssl=True)
server = await discovery.probe_server("http://localhost:3000")
if server is None:
    print(discovery.error)
```

### SecurityAnalyzer
Analyzes servers for vulnerabilities.
```python
from mcp_scanner.scanner import SecurityAnalyzer

analyzer = SecurityAnalyzer()
vulnerabilities = await analyzer.scan(server)
for result in analyzer.results:   # one per check: finding, passed, skipped or error
    print(result.title, result.status, result.reason)
```

### ReportGenerator
Generates reports in multiple formats.
```python
from mcp_scanner.scanner import ReportGenerator

reporter = ReportGenerator()
await reporter.generate(
    server_info=server,
    vulnerabilities=vulnerabilities,
    output_path="report.html",
    format="html",
    results=analyzer.results,
)
```

## Utilities

### Logger
```python
from mcp_scanner.utils import setup_logger

logger = setup_logger(level="DEBUG")
logger.info("Scanning started")
```

### Network
```python
from mcp_scanner.utils import http_get, parse_url

status, text, headers = await http_get("http://example.com")
host, port, path = parse_url("http://example.com:3000/api")
```
