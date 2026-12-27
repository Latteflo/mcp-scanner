# Changelog

All notable changes to this project will be documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [0.6.0] - 2026-12-27

### Added
- Command injection is found in tools that hide their output, by the delay of an injected `sleep`
- SSRF and XXE are found in tools that hide their output, if the server runs on the same machine: the scanner opens a listener on 127.0.0.1 and sees the request arrive

### Changed
- These three checks report "inconclusive" instead of passing when a tool does not show enough to tell
- SSRF is CRITICAL when a tool returns the content of a loopback address

## [0.5.0] - 2026-12-27

### Changed
- **No tool is called unless you allow it**, with `--allow-tool NAME` (new, also in the dashboard and the GitHub Action) or `--active`. Judging by names and by the server's own labels let tools such as `wipe_search_index` through
- **Baselines record which tools a finding is about.** A second vulnerable tool, or a higher severity, is reported as new. Baselines from 0.4 and earlier are not used and must be saved again
- Every vulnerable tool is its own finding, instead of only the first one
- Compliance mappings follow ISO/IEC 27001:2022, PCI DSS 4.0.1 and NIST CSF 2.0; encryption findings map to SOC 2 CC6.7 instead of CC6.6
- The dashboard refuses unknown host names and requests from other websites; `serve --allow-host` adds a name

### Fixed
- SQL injection passed as safe when the server hid its errors. It is now found by comparing replies, or reported as inconclusive
- Text such as "Operating system: Linux" was reported as a leaked prompt
- Reports say so when a check found something but could not test everything
- Exit code 3 also when requests failed in a check whose findings are all in the baseline

## [0.4.0] - 2026-12-27

### Added
- Scans servers built with the official MCP SDK, over Streamable HTTP (protocol 2026-07-28 and earlier) and HTTP+SSE. Previously the scanner could not connect to them
- `--stdio` scans servers that run as a local command, with `--env` for their variables
- `--token`, `--active`, `--insecure` and `--plugin-dir`; `--token`, `--active` and `--insecure` are also in the dashboard
- Every report shows which checks were skipped or failed, and why
- GitHub Action with inputs; tests that scan real servers

### Changed
- Tools that may change something are only called with `--active`
- Exit code 3 now covers every incomplete scan, also for `compliance`; Ctrl-C exits with 130
- Compliance controls whose checks did not run are "not tested" instead of passing
- `--plugin-dir` is required to run plugins
- The demo server listens on localhost only, unless `MCP_HOST` is set
- Installed as the package `mcp_scanner`; dependencies are declared and unused ones are gone

### Fixed
- The LICENSE file was GPLv2 although the project is MIT licensed
- Text from a scanned server could run scripts in the dashboard and HTML reports
- Web pages that are not MCP servers were reported as vulnerable ones
- Findings based only on a server repeating the scanner's own input
- Prompt injection and tool chaining findings based on parts of words or on file parameters
- The ReDoS check could pass a vulnerable server that was briefly busy
- `compliance --framework` was ignored; the dashboard ran different checks from the CLI
- The installed package lacked its entry point; the Docker images did not work

### Removed
- `discover` command and the unused configuration module

## [0.3.0] - 2026-03-29

### Added
- Web dashboard (`mcp-security-scanner serve`) with live SSE streaming
- Scan history panel — timestamp, target, framework, findings count, risk score
- SVG charts on Results page — severity donut and category bar chart
- Compliance section with per-framework score cards and coverage bars
- Compact export toolbar in sticky topbar (JSON / HTML / PDF / SARIF)
- On-demand report export via `POST /api/scan/{id}/export`
- 10 new security checks bringing total to 27:
  - MCP-JWT-001: JWT alg:none bypass
  - MCP-CAP-001: Dangerous capability exposure
  - MCP-DOS-001: Unbounded tool output
  - MCP-DOS-002: ReDoS via schema regex
  - MCP-PROTO-001: Protocol version not enforced
  - MCP-RES-001: Resource URI path traversal
  - MCP-OAUTH-001: OAuth scope bypass
  - MCP-AI-003: Indirect prompt injection
  - MCP-AI-004: System prompt leakage
  - MCP-AI-005: Confused deputy / tool chaining
- SSE transport support (Claude Desktop / VS Code MCP integrations)
- SARIF 2.1.0 output for GitHub Security tab integration
- Compliance mapping across ISO 27001, NIST CSF, NIST 800-53, MITRE ATT&CK, PCI DSS, SOC 2
- Baseline / diff mode (`--save-baseline` / `--baseline`)
- PDF report: A4 layout, cover page, executive summary, remediation plan

### Fixed
- CORS check: case-insensitive header lookup
- Path traversal: tests all payload variants including absolute paths
- Check ordering: OAuth probe runs before ReDoS to prevent timeout

### Changed
- PDF reporter fully rewritten — no emoji, clean A4 layout, colored severity cells
- Repository restructured: Docker files in `docker/`, community files in `.github/`

## [0.2.0] - 2025-10-15

### Added
- PDF report generation with ReportLab
- CORS misconfiguration check (MCP-CORS-001)
- Rate limiting detection (MCP-RATE-001)
- SQL injection, command injection, path traversal checks
- GitHub Actions CI/CD
- Pytest suite with coverage

### Changed
- Upgraded from 5 to 10+ security checks
- Improved vulnerability detection accuracy

## [0.1.0] - 2025-10-14

### Added
- Initial release
- Core scanning engine with async architecture
- Authentication and encryption checks
- HTML and JSON report generation
- Click-based CLI

[0.3.0]: https://github.com/Latteflo/mcp-scanner/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Latteflo/mcp-scanner/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Latteflo/mcp-scanner/releases/tag/v0.1.0
