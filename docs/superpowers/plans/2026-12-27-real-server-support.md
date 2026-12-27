# Real MCP Server Support Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the scanner work on real MCP servers, safely, with reports that never call an untested thing a pass.

**Architecture:** Checks keep their shape, but send everything through `mcp_post(server, payload, ...)`, which owns protocol negotiation, credentials and the safety gate. A per-check probe log records what was sent, refused or withheld; one runner turns that into an outcome used by the CLI, dashboard and every report.

**Tech Stack:** Python 3.10+, aiohttp, pydantic, click, FastAPI; official `mcp` SDK for tests only.

**Spec:** docs/superpowers/specs/2026-12-27-real-server-support-design.md

## Global Constraints

- Protocol versions: `2026-07-28` (stateless) first, then `initialize` with `2025-11-25`, then HTTP+SSE.
- Tokens and URL query strings never appear in reports, logs or `repr`.
- No destructive payloads; `tools/call` on a tool that may change something requires `--active`, enforced in the transport.
- No new check IDs; no stdio; no PyPI release; no license change.

## Review Focus

- Server that rate-limits the scan: later checks must not "pass" on 429 replies (Task 1).
- Tool that echoes its input: must not be reported as vulnerable (Task 2).
- Login-protected legacy server with a weak JWT secret: forged token needs its own session (Task 2).
- API key in the URL query: used for requests, absent from every report (Task 1, 3).
- Redirect to another host: the scanner must not follow it out of scope (Task 1).

### Task 1: Connection layer, safety gate, discovery

**Files:** create `src/utils/transport.py`, `src/utils/probe.py`, `src/utils/safety.py`, `tests/integration/`; modify `src/utils/network.py`, `src/models/server.py`, `src/scanner/discovery.py`.

**Interfaces (produces):**
- `mcp_post(server, payload, timeout=30.0, headers=None, authenticate=True, retry_rate_limit=True) -> (status, text, headers)`
- `negotiate(endpoint, headers, verify_ssl, timeout) -> Negotiation(session, status, headers, error)`
- `ProbeLog(answered, failed, withheld, skip_reason, last_error)`, `track_probes()`, `skip(reason) -> None`
- `may_call(server, tool) -> bool`, `is_mutating(server, tool) -> bool`
- `tool_arguments(server, tool, payload, names) -> dict | None`, `strip_echo(text, payload) -> str`
- `MCPServer.url` (path, no query), `.endpoint` (with query), `.origin`, `.active_probing`, `.login_required`, `.capabilities`

- [ ] Integration tests against SDK servers: stateless, sessions, SSE, bearer login, web page, API key, cross-host redirect, rate limit. See them fail, implement, see them pass, commit.

### Task 2: Checks on the new layer

**Files:** modify all of `src/checks/`, `src/scanner/analyzer.py`; create `src/checks/posture.py`, `src/checks/registry.py`; update `tests/test_checks/`, `tests/test_scanner/test_analyzer.py`.

**Interfaces (produces):**
- `Check(key, title, ids, severity, run, needs_tools)`, `CHECKS: list[Check]`
- `CheckResult(key, title, ids, status, reason, findings)`; `status` is `finding | passed | skipped | error`
- `SecurityAnalyzer(extra_checks=()).scan(server, on_result=None) -> list[Vulnerability]`, `.results`

- [ ] Tests: SDK vulnerable server yields MCP-INJ-003 with `--active` and "skipped" without; safe and echo servers yield no injection finding; weak JWT found on a session server; server dying mid-scan yields `error`, not `passed`. Implement, pass, commit.

### Task 3: CLI, dashboard, reports, plugins

**Files:** modify `src/main.py`, `src/web/app.py`, `src/web/static/index.html`, `src/scanner/reporter.py`, `src/scanner/pdf_reporter.py`, `src/scanner/plugins.py`, `src/compliance/reporter.py`, `plugins/example_headers_check.py`.

- CLI options: `--token` (env `MCP_TOKEN`), `--active`, `--insecure`, `--plugin-dir`. Exit code 3 whenever a scan could not complete.
- Dashboard runs the same `CHECKS`; controls whose checks did not run are `not_tested`, never passing.

- [ ] Tests for exit codes, CLI/dashboard parity, secrets absent from all formats, plugin loading. Implement, pass, commit.

### Task 4: Packaging, Docker, CI, docs

**Files:** `pyproject.toml`, `requirements*.txt`, `docker/*`, `action.yml`, `.github/workflows/*`, `README.md`, `docs/*`, `CLAUDE.md`.

- [ ] Install the wheel in a clean environment and run a scan with it; build and run the Docker images; lint enforced in CI; commit and push.
