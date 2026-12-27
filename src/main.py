import asyncio
import os
import shlex
import sys
from collections import Counter
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent))

from checks.registry import CHECKS
from compliance.coverage import FRAMEWORK_NAMES
from scanner import MCPDiscovery, PluginManager, ReportGenerator, SecurityAnalyzer
from utils import __version__, setup_logger
from utils.text import for_terminal
from utils.stdio import display_command
from utils.transport import close, public_url

console = Console()

EXIT_INCOMPLETE = 3


@click.group()
@click.version_option(version=__version__)
def cli():
    """
    🔒 MCP Security Scanner & Auditor
    
    A comprehensive security auditing tool for Model Context Protocol servers
    with compliance framework support.
    """
    pass


def connection_options(command):
    """Options shared by every command that connects to a server."""
    for option in reversed([
        click.option("--target", "-t", help="URL of the MCP server"),
        click.option("--stdio", metavar="COMMAND",
                     help="Command that starts the MCP server, for servers that speak stdio. "
                          "It runs with your rights"),
        click.option("--env", "env", multiple=True, metavar="NAME[=VALUE]",
                     help="Environment variable for the --stdio server. Without a value, "
                          "your own is passed on. Can be repeated"),
        click.option("--token", envvar="MCP_TOKEN", show_envvar=True,
                     help="Bearer token for servers that require a login"),
        click.option("--allow-tool", "allow_tools", multiple=True, metavar="NAME",
                     help="Call this tool to test it. Can be repeated. By default no tool is called"),
        click.option("--active", is_flag=True,
                     help="Call every tool, also those that change or delete something"),
        click.option("--insecure", is_flag=True, help="Accept untrusted TLS certificates"),
        click.option("--plugin-dir", type=click.Path(file_okay=False, path_type=Path),
                     help="Also run the check plugins in this directory (runs their code)"),
        click.option("--verbose", "-v", is_flag=True, help="Enable verbose output"),
    ]):
        command = option(command)
    return command


def _parse_command(target, stdio, env):
    """Turn --stdio and --env into (command, environment); (None, {}) for a URL."""
    if bool(target) == bool(stdio):
        raise click.UsageError("Give either --target or --stdio.")
    if not stdio:
        if env:
            raise click.UsageError("--env needs --stdio.")
        return None, {}
    source = click.get_current_context().get_parameter_source("token")
    if source is click.core.ParameterSource.COMMANDLINE:
        raise click.UsageError("--token is for --target. Use --env to pass a credential.")
    try:
        command = shlex.split(stdio, posix=os.name != "nt")
    except ValueError as e:
        raise click.UsageError(f"--stdio: {e}") from None
    if not command:
        raise click.UsageError("--stdio: the command is empty.")
    variables = {}
    for item in env:
        name, given, value = item.partition("=")
        if not given:
            if name not in os.environ:
                raise click.UsageError(f"--env: {name} is not set.")
            value = os.environ[name]
        variables[name] = value
    return command, variables


async def _connect_and_analyze(target, command, env, token, allow_tools, active, insecure, plugin_dir):
    """Discover and analyze a server. Exits with INCOMPLETE if it cannot connect."""
    extra_checks = []
    if plugin_dir:
        plugins = PluginManager(plugin_dir)
        plugins.load_plugins()
        extra_checks = plugins.as_checks()

    with console.status("[bold green]Discovering MCP server..."):
        discovery = MCPDiscovery(verify_ssl=not insecure, token=token, active=active, allow_tools=allow_tools)
        if command:
            server = await discovery.probe_command(command, env)
        else:
            server = await discovery.probe_server(target)
    if not server:
        console.print("[bold red]❌ Could not connect to MCP server[/bold red]")
        console.print(f"[dim]{for_terminal(discovery.error)}[/dim]")
        sys.exit(EXIT_INCOMPLETE)

    console.print(f"[green]✓[/green] Server discovered at {for_terminal(server.url)}")
    if server.name:
        console.print(f"  Name: {for_terminal(server.name)} {for_terminal(server.version or '')}")
    if server.login_required:
        what = "rejected the token" if token else "requires a login; use --token"
        console.print(f"  [yellow]The server {what}. Only its outside can be checked.[/yellow]")
    else:
        console.print(f"  Protocol: {for_terminal(server.protocol_version)} ({server.transport})")
        console.print(f"  Tools: {len(server.tools)}")
        console.print(f"  Resources: {len(server.resources)}")
        for name in allow_tools:
            if name not in server.tools:
                console.print(f"  [yellow]⚠ --allow-tool: there is no tool '{for_terminal(name)}'[/yellow]")
        if server.tools and not active and not set(allow_tools) & set(server.tools):
            console.print(
                "  [yellow]No tool will be called, so flaws inside tools are not tested. "
                "Use --allow-tool NAME, or --active on a test instance.[/yellow]"
            )
    console.print()

    analyzer = SecurityAnalyzer(extra_checks)
    try:
        with console.status("[bold green]Analyzing security posture..."):
            await analyzer.scan(server)
    finally:
        await close(server)
    console.print("[green]✓[/green] Analysis complete\n")
    return server, analyzer


def _print_untested(results) -> None:
    """List what was left untested, so that silence is not taken for safety."""
    verdicts = sum(r.status in ("passed", "finding") for r in results)
    console.print(f"[bold]{verdicts} of {len(results)} checks reached a verdict[/bold]")
    marks = {
        "error": "[red]failed [/red]",
        "skipped": "[dim]skipped[/dim]",
        "finding": "[yellow]partly [/yellow]",
    }
    by_reason = {}
    for result in results:
        if result.reason:
            by_reason.setdefault((result.status, result.reason), []).append(result.title)
    for (status, reason), titles in by_reason.items():
        console.print(
            f"  {marks[status]} {for_terminal(', '.join(titles))}: [dim]{for_terminal(reason)}[/dim]"
        )


def _exit_code(vulnerabilities, results) -> int:
    """
    0  no HIGH or CRITICAL findings
    1  at least one HIGH finding
    2  at least one CRITICAL finding
    3  the scan could not be completed, so finding nothing means nothing
    """
    severities = {v.severity.value for v in vulnerabilities}
    if "CRITICAL" in severities:
        return 2
    if "HIGH" in severities:
        return 1
    return EXIT_INCOMPLETE if any(r.failed for r in results) else 0


def _run(work, verbose: bool) -> None:
    """Run a command's coroutine; anything unexpected means an incomplete scan."""
    try:
        code = asyncio.run(work)
    except Exception as e:
        console.print(f"\n[bold red]❌ Error:[/bold red] {for_terminal(e)}")
        if verbose:
            console.print_exception()
        code = EXIT_INCOMPLETE
    sys.exit(code)


@cli.command()
@connection_options
@click.option("--output", "-o", default=None, help="Output file [default: reports/scan_results.<format>]")
@click.option("--format", "-f", type=click.Choice(["json", "html", "terminal", "pdf", "sarif"]), default="terminal")
@click.option("--baseline", "-b", default=None,
              help="Path to a baseline scan JSON. Only new findings (not in the baseline) are reported.")
@click.option("--save-baseline", default=None,
              help="Save current findings as a baseline JSON to this path for future diff scans.")
def scan(target, stdio, env, token, allow_tools, active, insecure, plugin_dir, verbose, output, format, baseline, save_baseline):
    """Scan an MCP server for security vulnerabilities.

    Exit codes: 0 no HIGH or CRITICAL findings, 1 HIGH, 2 CRITICAL,
    3 the scan could not be completed.
    """

    command, variables = _parse_command(target, stdio, env)

    async def run_scan() -> int:
        setup_logger(level="DEBUG" if verbose else "INFO")
        console.print("\n[bold cyan]🔍 Starting MCP Security Scan[/bold cyan]")
        console.print(f"[dim]Target: {for_terminal(display_command(command) if command else public_url(target))}[/dim]\n")

        server, analyzer = await _connect_and_analyze(
            target, command, variables, token, allow_tools, active, insecure, plugin_dir)
        vulnerabilities = analyzer.vulnerabilities

        # Save first: the baseline must hold everything, not only what is new.
        if save_baseline:
            _save_baseline(vulnerabilities, server.url, save_baseline, console)
        if baseline:
            vulnerabilities = _apply_baseline(vulnerabilities, baseline, console)

        console.print("[bold]📊 Scan Results:[/bold]\n")
        colors = {"CRITICAL": "red", "HIGH": "orange1", "MEDIUM": "yellow", "LOW": "blue", "INFO": "green"}
        counts = Counter(v.severity.value for v in vulnerabilities)
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Severity", style="dim")
        table.add_column("Count", justify="right")
        for severity, color in colors.items():
            if counts[severity]:
                table.add_row(f"[{color}]{severity}[/{color}]", str(counts[severity]))
        console.print(table if counts else "[green]No findings.[/green]")

        if vulnerabilities:
            console.print("\n[bold]🚨 Findings:[/bold]\n")
            ranked = sorted(vulnerabilities, key=lambda v: list(colors).index(v.severity.value))
            for vuln in ranked:
                color = colors[vuln.severity.value]
                console.print(f"  [{color}]{vuln.severity.value:<8}[/{color}] {vuln.id}  {for_terminal(vuln.title)}")
        console.print()
        _print_untested(analyzer.results)

        if format != "terminal":
            report_path = await ReportGenerator().generate(
                server_info=server,
                vulnerabilities=vulnerabilities,
                output_path=output or f"reports/scan_results.{format}",
                format=format,
                results=analyzer.results,
            )
            console.print(f"\n[green]✓[/green] Report saved to: {for_terminal(report_path)}")

        console.print()
        return _exit_code(vulnerabilities, analyzer.results)

    _run(run_scan(), verbose)


@cli.command()
@connection_options
@click.option("--output", "-o", default=None, help="Output file [default: reports/compliance_report.<ext>]")
@click.option("--format", "-f", type=click.Choice(["json", "terminal", "markdown"]), default="terminal")
@click.option("--framework", "-fw", multiple=True, type=click.Choice(list(FRAMEWORK_NAMES)),
              help="Specific frameworks to assess (can be used multiple times)")
def compliance(target, stdio, env, token, allow_tools, active, insecure, plugin_dir, verbose, output, format, framework):
    """Run compliance assessment against security frameworks.

    Uses the same exit codes as scan.
    """

    command, variables = _parse_command(target, stdio, env)

    async def run_compliance() -> int:
        from compliance import ComplianceReportGenerator

        setup_logger(level="DEBUG" if verbose else "INFO")
        console.print("\n[bold cyan]🔒 Starting Compliance Assessment[/bold cyan]")
        console.print(f"[dim]Target: {for_terminal(display_command(command) if command else public_url(target))}[/dim]")
        console.print(f"[dim]Frameworks: {', '.join(framework) or 'all'}[/dim]\n")

        server, analyzer = await _connect_and_analyze(
            target, command, variables, token, allow_tools, active, insecure, plugin_dir)
        reporter = ComplianceReportGenerator(analyzer.results, framework)
        if format == "terminal":
            reporter.generate_terminal_report(server, analyzer.vulnerabilities)
        elif format == "json":
            path = reporter.generate_json_report(
                server, analyzer.vulnerabilities, output or "reports/compliance_report.json")
            console.print(f"[green]✓[/green] Report saved to: {for_terminal(path)}")
        else:
            path = reporter.generate_markdown_report(
                server, analyzer.vulnerabilities, output or "reports/compliance_report.md")
            console.print(f"[green]✓[/green] Report saved to: {for_terminal(path)}")
        _print_untested(analyzer.results)
        return _exit_code(analyzer.vulnerabilities, analyzer.results)

    _run(run_compliance(), verbose)


@cli.command()
@click.option("--framework", "-f", 
              type=click.Choice(["ISO27001", "NIST_CSF", "NIST_800_53", "MITRE_ATTCK", "PCI_DSS", "SOC2", "ALL"]),
              default="ALL",
              help="Framework to display controls for")
def frameworks(framework: str):
    """List supported compliance frameworks and their controls.
    
    Examples:
        # Show all frameworks
        mcp-scanner frameworks
        
        # Show ISO 27001 controls
        mcp-scanner frameworks --framework ISO27001
        
        # Show NIST CSF controls
        mcp-scanner frameworks --framework NIST_CSF
    """
    
    try:
        from compliance import (
            ISO27001_CONTROLS,
            NIST_CSF_CONTROLS,
            NIST_800_53_CONTROLS,
            MITRE_ATTCK_TECHNIQUES,
            PCI_DSS_CONTROLS,
            SOC2_CONTROLS,
        )
    except ImportError:
        console.print("[bold red]❌ Compliance module not found![/bold red]")
        console.print("Make sure compliance module is properly installed.")
        sys.exit(1)
    
    console.print("\n[bold cyan]📋 Compliance Frameworks[/bold cyan]\n")
    
    frameworks_data = {
        "ISO27001": (FRAMEWORK_NAMES["ISO27001"], ISO27001_CONTROLS, "Information Security Management System"),
        "NIST_CSF": (FRAMEWORK_NAMES["NIST_CSF"], NIST_CSF_CONTROLS, "Risk-based cybersecurity approach"),
        "NIST_800_53": ("NIST SP 800-53 Rev. 5", NIST_800_53_CONTROLS, "Security and privacy controls"),
        "MITRE_ATTCK": ("MITRE ATT&CK", MITRE_ATTCK_TECHNIQUES, "Adversarial tactics and techniques"),
        "PCI_DSS": (FRAMEWORK_NAMES["PCI_DSS"], PCI_DSS_CONTROLS, "Payment Card Industry security"),
        "SOC2": ("SOC 2 Type II", SOC2_CONTROLS, "Service Organization Controls"),
    }
    
    if framework == "ALL":
        # Summary table of all frameworks
        summary_table = Table(show_header=True, header_style="bold magenta", show_lines=True)
        summary_table.add_column("Framework", style="cyan", width=15)
        summary_table.add_column("Full Name", width=35)
        summary_table.add_column("Controls", justify="center", width=10)
        summary_table.add_column("Description", style="dim", width=30)
        
        for fw_key, (fw_name, controls, description) in frameworks_data.items():
            summary_table.add_row(
                fw_key,
                fw_name,
                str(len(controls)),
                description
            )
        
        console.print(summary_table)
        console.print("\n[dim]💡 Use --framework <NAME> to see detailed controls for a specific framework[/dim]")
        console.print("[dim]   Example: mcp-scanner frameworks --framework ISO27001[/dim]\n")
    
    else:
        # Detailed view of specific framework
        if framework not in frameworks_data:
            console.print(f"[bold red]❌ Unknown framework: {framework}[/bold red]")
            return
        
        fw_name, controls, description = frameworks_data[framework]
        
        console.print(f"[bold]{fw_name}[/bold]")
        console.print(f"[dim]{description}[/dim]")
        console.print(f"\nTotal Controls: [bold cyan]{len(controls)}[/bold cyan]\n")
        
        # Detailed controls table
        control_table = Table(show_header=True, header_style="bold magenta", show_lines=True)
        control_table.add_column("Control ID", style="bold cyan", width=12)
        control_table.add_column("Name", width=40)
        control_table.add_column("Category", style="dim", width=35)
        
        for control_id, control in sorted(controls.items()):
            name = control.name
            if len(name) > 40:
                name = name[:37] + "..."
            
            category = control.category
            if len(category) > 35:
                category = category[:32] + "..."
            
            control_table.add_row(
                control.id,
                name,
                category
            )
        
        console.print(control_table)
        console.print()


@cli.command()
def checks():
    """List all available security checks."""
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Check", style="cyan")
    table.add_column("Severity")
    table.add_column("Finding IDs")
    for check in CHECKS:
        table.add_row(check.title, check.severity, ", ".join(check.ids))
    console.print(table)
    console.print(f"{len(CHECKS)} checks. Severity is the usual one; evidence can change it.")


_SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _apply_baseline(vulnerabilities, baseline_path: str, console) -> list:
    """
    Leave out the findings that a previous scan already recorded.

    A finding is known when the baseline has the same ID, at the same or a higher
    severity, for every place the finding names. So a second vulnerable tool, or a
    known problem that got worse, is reported.

    A plain list of IDs is also accepted. It ignores those IDs everywhere.
    """
    import json as _json
    try:
        with open(baseline_path) as f:
            baseline = _json.load(f)

        ignored, known = set(), {}
        if isinstance(baseline, list):
            ignored = set(baseline)
        elif "findings" not in baseline:
            console.print(
                "[yellow]⚠ This baseline is from an older version, which did not record the "
                "tools. It is not used; make a new one with --save-baseline.[/yellow]\n"
            )
            return vulnerabilities
        else:
            for entry in baseline["findings"]:
                rank = _SEVERITIES.index(entry["severity"])
                for place in entry["places"]:
                    key = (entry["id"], place)
                    known[key] = max(rank, known.get(key, 0))

        def is_known(vuln) -> bool:
            rank = _SEVERITIES.index(vuln.severity.value)
            return vuln.id in ignored or all(
                known.get((vuln.id, place), -1) >= rank for place in vuln.places
            )

        new_vulns = [v for v in vulnerabilities if not is_known(v)]
        if suppressed := len(vulnerabilities) - len(new_vulns):
            console.print(
                f"[dim]Baseline: suppressed {suppressed} known finding(s), "
                f"{len(new_vulns)} new finding(s) remain.[/dim]\n"
            )
        else:
            console.print("[dim]Baseline: no previously known findings to suppress.[/dim]\n")
        return new_vulns

    except FileNotFoundError:
        console.print(f"[yellow]⚠ Baseline file not found: {for_terminal(baseline_path)}[/yellow]")
        return vulnerabilities
    except Exception as e:
        console.print(f"[yellow]⚠ Could not load baseline: {for_terminal(e)}[/yellow]")
        return vulnerabilities


def _save_baseline(vulnerabilities, target: str, output_path: str, console):
    """
    Record the current findings as a baseline for future scans.

    Only what identifies a finding is stored, not its wording, so that a baseline
    survives scanner updates.
    """
    import json as _json
    from datetime import datetime
    try:
        baseline = {
            "created_at": datetime.now().isoformat(),
            "target": target,
            "findings": [
                {"id": v.id, "severity": v.severity.value, "places": sorted(v.places)}
                for v in sorted(vulnerabilities, key=lambda v: (v.id, sorted(v.places)))
            ],
        }
        with open(output_path, "w") as f:
            _json.dump(baseline, f, indent=2)
        console.print(f"[green]✓[/green] Baseline saved to: {for_terminal(output_path)}")
    except Exception as e:
        console.print(f"[yellow]⚠ Could not save baseline: {for_terminal(e)}[/yellow]")


@cli.command()
@click.option("--host", default="127.0.0.1", show_default=True, help="Bind host")
@click.option("--port", default=8080, show_default=True, help="Bind port")
@click.option("--allow-host", "allow_hosts", multiple=True, metavar="NAME",
              help="Also answer to this host name, for use behind a proxy. Can be repeated")
@click.option("--no-browser", is_flag=True, default=False, help="Do not auto-open browser on start")
def serve(host: str, port: int, allow_hosts: tuple, no_browser: bool):
    """Launch the web dashboard UI.

    Opens a browser-based interface where any user can enter a target URL,
    run a scan with live progress, and download reports — no CLI required.

    Example:
        mcp-scanner serve
        mcp-scanner serve --port 9090 --no-browser
    """
    import threading
    import time
    import webbrowser
    import uvicorn
    from web.app import create_app

    app = create_app([host, *allow_hosts])

    url = f"http://{host}:{port}"
    console.print("\n[bold cyan]MCP Security Scanner — Web Dashboard[/bold cyan]")
    console.print(f"[green]Listening on:[/green] {url}")
    console.print("[dim]Press Ctrl+C to stop[/dim]\n")

    if not no_browser:
        def _open_browser():
            time.sleep(1.2)   # give uvicorn time to bind before opening
            webbrowser.open(url)
        threading.Thread(target=_open_browser, daemon=True).start()

    uvicorn.run(app, host=host, port=port, log_level="warning")


def main():
    """Main entry point."""
    try:
        cli()
    except KeyboardInterrupt:
        console.print("\n\n[yellow]⚠ Scan interrupted by user[/yellow]\n")
        sys.exit(130)
    except Exception as e:
        console.print(f"\n[bold red]❌ Unexpected error:[/bold red] {for_terminal(e)}\n")
        sys.exit(EXIT_INCOMPLETE)


if __name__ == "__main__":
    main()
