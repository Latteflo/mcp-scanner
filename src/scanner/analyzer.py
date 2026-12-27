"""
Runs the security checks and records what became of each one
"""

import sys
from pathlib import Path
from typing import Callable, List, Optional, Sequence

sys.path.insert(0, str(Path(__file__).parent.parent))
from checks.registry import CHECKS, Check, CheckResult
from compliance.mapper import ComplianceMapper
from models import MCPServer, Vulnerability
from utils.logger import get_logger
from utils.probe import track_probes

logger = get_logger("analyzer")

_LOCAL = "does not apply to a server that is started locally"
_LOGIN_NEEDED = "the server requires a login; pass a token to test this"


class SecurityAnalyzer:
    """Analyzes MCP servers for security vulnerabilities with compliance mapping"""

    def __init__(self, extra_checks: Sequence[Check] = ()):
        self.checks: List[Check] = [*CHECKS, *extra_checks]
        self.results: List[CheckResult] = []
        self.vulnerabilities: List[Vulnerability] = []
        self.compliance_mapper = ComplianceMapper()

    async def scan(
        self,
        server: MCPServer,
        on_result: Optional[Callable[[CheckResult], None]] = None,
    ) -> List[Vulnerability]:
        """
        Run every check against a server.

        Returns the findings. ``self.results`` afterwards holds one CheckResult per
        check, including those that found nothing or could not run. ``on_result`` is
        called after each check, for progress display.
        """
        logger.info(f"Starting security analysis of {server.url}")
        self.results = []
        self.vulnerabilities = []

        for check in self.checks:
            result = await self._run(check, server)
            for vuln in result.findings:
                self._map_to_frameworks(vuln)
                logger.warning(f"Found: {vuln.title}")
            self.results.append(result)
            self.vulnerabilities += result.findings
            if on_result:
                on_result(result)

        logger.info(f"Analysis complete: {len(self.vulnerabilities)} issues found")
        return self.vulnerabilities

    async def _run(self, check: Check, server: MCPServer) -> CheckResult:
        def outcome(
            status: str,
            reason: str = "",
            findings: Sequence[Vulnerability] = (),
            incomplete: bool = False,
            failed: bool = False,
        ) -> CheckResult:
            return CheckResult(
                check.key, check.title, check.ids, status, reason, list(findings),
                incomplete or status == "error", failed or status == "error",
            )

        if check.network_only and server.command:
            return outcome("skipped", _LOCAL)
        if check.needs_tools and not server.tools:
            if server.login_required:
                return outcome("skipped", _LOGIN_NEEDED, incomplete=True)
            if problem := server.metadata.get("tools_error"):
                return outcome("error", f"could not list tools: {problem}")
            return outcome("skipped", "the server lists no tools")

        with track_probes() as log:
            try:
                found = await check.run(server)
            except Exception as e:
                logger.error(f"Check '{check.key}' failed: {e}")
                return outcome("error", f"the check failed: {type(e).__name__}: {e}")

        findings = found if isinstance(found, list) else [found] if found else []

        # Finding nothing, or nothing more, only counts for what was really tested.
        status, reason = "", ""
        if log.failed:
            total = log.failed + log.answered
            status, reason = "error", f"{log.failed} of {total} requests failed: {log.last_error}"
        elif log.skip_reason:
            status, reason = "skipped", log.skip_reason
        elif log.withheld:
            part = "partly tested; " if log.answered else ""
            need = (
                "may write to files, so name it with --allow-tool to test it"
                if server.active_probing
                else "needs --allow-tool or --active"
            )
            status, reason = "skipped", f"{part}{need}: {', '.join(sorted(log.withheld))}"
        incomplete = bool(log.failed or log.incomplete or log.withheld)

        if findings:
            return outcome("finding", reason if incomplete else "", findings, incomplete, bool(log.failed))
        if status:
            return outcome(status, reason, incomplete=incomplete)
        if check.key == "resource-traversal" and server.login_required:
            return outcome("skipped", _LOGIN_NEEDED, incomplete=True)
        if not log.answered and not check.static:
            return outcome("skipped", "no tool on this server takes this kind of input")
        return outcome("passed")

    def _map_to_frameworks(self, vuln: Vulnerability) -> None:
        for framework in self.compliance_mapper.get_frameworks(vuln.id):
            controls = self.compliance_mapper.get_controls(vuln.id, framework)
            vuln.add_compliance_mapping(framework.value, [c.to_dict() for c in controls])
