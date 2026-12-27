# Usage Guide

See the [README](../README.md) for installation, options and exit codes.

## Basic Usage

### Scan a Single Server
```bash
mcp-scanner scan --target http://example.com:3000
```

This calls no tools. To test inside a tool, name it:
```bash
mcp-scanner scan --target http://example.com:3000 --allow-tool search_docs
```

### Generate Different Report Formats

**Terminal Output (default):**
```bash
mcp-scanner scan --target http://example.com:3000 --format terminal
```

**JSON Report:**
```bash
mcp-scanner scan --target http://example.com:3000 --format json --output reports/scan.json
```

**HTML Report:**
```bash
mcp-scanner scan --target http://example.com:3000 --format html --output reports/scan.html
```

### List Available Checks
```bash
mcp-scanner checks
```

### Verbose Mode
```bash
mcp-scanner scan --target http://example.com:3000 --verbose
```

## Demo

```bash
python examples/vulnerable_server_http.py &
mcp-scanner scan --target http://localhost:3000 --active
```

## Advanced Usage

### Scanning HTTPS Servers
```bash
mcp-scanner scan --target https://secure.example.com:443
```

### Custom Output Location
```bash
mcp-scanner scan --target http://example.com:3000 \
  --format html \
  --output /path/to/custom/report.html
```

## Understanding Results

### Severity Levels
- **CRITICAL** (🔴) - Immediate action required
- **HIGH** (🟠) - Important security issue
- **MEDIUM** (🟡) - Should be addressed
- **LOW** (🔵) - Minor issue
- **INFO** (🟢) - Informational

### Risk Score
- **0-30**: Low risk
- **31-60**: Medium risk
- **61-100**: High risk

## Troubleshooting

### "Could not connect to MCP server"
The line below the message says why. Common cases:
- **connection failed**: the server is not running, or the host or port is wrong
- **certificate**: use `--insecure` if you trust the server
- no MCP server at this address: add the path of the endpoint, such as `/mcp`

### Many checks are skipped
- "needs --allow-tool or --active": the check has to call tools. Name the ones that are safe to call with `--allow-tool`, or use `--active` on a test instance
- "inconclusive": the tool was called, but its replies neither show a flaw nor rule one out, for example because the tool answers only "done". Test it by hand. For SSRF and XXE, scanning the server on your own machine, outside a container, can give a clear answer
- a login is needed: pass `--token` or set `MCP_TOKEN`

### "Permission denied"
- Check file permissions on reports directory
- Run with appropriate user permissions

### Import errors
- Ensure virtual environment is activated
- Run `pip install -e .`

## PDF Reports

```bash
mcp-scanner scan --target http://example.com:3000 --format pdf --output report.pdf
```

Contains a summary with a risk score, every finding with its remediation, and a table of what was tested.
