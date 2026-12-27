# Real MCP server support: design

Status: approved 2026-12-27.

## Intent

The scanner finds the bundled demo server's flaws but cannot scan a server
built with the official MCP SDK. Make it work on real servers, and make its
reports trustworthy. This is primarily a portfolio project: a live scanner
that maps findings to compliance frameworks.

## Goals

1. **Connect properly.** One shared connection layer used by every check.
   - Streamable HTTP with JSON or event-stream replies, and legacy HTTP+SSE.
   - Protocol 2026-07-28 (stateless) and the older `initialize` handshake.
   - The full target URL, including its path and query, is kept.
   - `--token` supplies a bearer token.
   - A server that demands a login is recognised as such, not "unreachable".
   - A page that merely mentions MCP is not an MCP server.
2. **Scan safely.** No destructive payloads. Tools that could change something
   are called only with `--active`.
3. **Report honestly.** CLI and dashboard run the same check list. Every check
   ends as finding, passed, or skipped with a reason. An error is never a pass.
4. **Test for real.** Integration tests run against official-SDK servers, both
   safe and vulnerable, plus an auth-protected server and a non-MCP page.
5. **Tidy up.** Working wheel, plugins, Docker, CI, README and CLAUDE.md.

## Non-goals

- New security checks.
- Scanning stdio servers.
- Publishing to PyPI, and choosing between MIT and GPLv2 (owner decisions).

## Anti-goals

- Passing tests that do not reflect real servers.
- Reporting a clean result for checks that never ran.

## Approaches

- **Shared connection layer inside the existing structure (chosen).** Fixes the
  cause once and keeps the checks and compliance mapping. Touches every check.
- **Patch `http_post` and the URL only.** Smaller, but sessions, both protocol
  generations and auth would still be handled separately by each check.
- **Rewrite on top of the official SDK client.** Least protocol code, but a
  scanner must send malformed requests and forged tokens that a conforming
  client will not send.

## Left to the builder

Module names, the exact wording of skip reasons, and test server layout.
