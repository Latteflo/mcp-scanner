# Security Policy

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, use [private vulnerability reporting](https://github.com/Latteflo/mcp-scanner/security/advisories/new).

Please include:
- Description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

## Response Timeline

- **Acknowledgment**: Within 48 hours
- **Initial Assessment**: Within 1 week
- **Fix Development**: Depends on severity
- **Public Disclosure**: After fix is released

## Scope

### In Scope
- Vulnerabilities in the scanner code (`src/` directory)
- Security issues in dependencies
- Authentication/authorization bypasses
- Data leakage or exposure

### Out of Scope
- Vulnerabilities in `examples/` directory (these are intentionally vulnerable test targets)
- Issues requiring physical access
- Social engineering attacks

## Responsible Disclosure

We practice coordinated vulnerability disclosure. We will:
- Work with you to understand and reproduce the issue
- Develop and test a fix
- Credit you in the release notes (unless you prefer anonymity)
- Coordinate public disclosure timing

## Security Best Practices for Users

### When Using This Scanner

1. **Always obtain authorization** before scanning
2. **Document scope** and timing of scans
3. **Use appropriate flags** (`--active`, `--insecure`) only when needed
4. **Protect reports** - they contain sensitive vulnerability data
5. **Keep updated** - use the latest version

### When Developing

1. **Run tests** before committing
2. **No secrets** in code or git history
3. **Dependencies** - keep updated, check for CVEs
4. **Code review** all security-related changes

## Known Security Considerations

### SSL Verification
- Default: Enabled (secure)
- Can be disabled with `--insecure` flag for testing
- Only disable when scanning trusted test environments

### What a scan does to the server
- By default, only tools that appear to be read-only are called
- `--active` calls every tool, including ones that may write, delete or send
- Redirects to another origin are not followed, so a token stays with its server

### Servers started with `--stdio`
- The command runs with your rights. Put a server you do not trust in a container
- It does not see your environment variables, except basic ones and those given with `--env`
- The dashboard cannot start commands, because it has no login

### Plugins
- `--plugin-dir` runs the Python code in that directory; only use code you trust

### Dashboard
- `mcp-scanner serve` has no login. Keep it on `127.0.0.1`

### Examples Directory
The `examples/` directory contains **intentionally vulnerable** code for testing the scanner. **Never** use this code in production.

---

Thank you for helping keep MCP Security Scanner secure!
