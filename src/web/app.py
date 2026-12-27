"""
Web dashboard backend for MCP Security Scanner.

Architecture:
- FastAPI handles all routes.
- POST /api/scan starts a background asyncio task and returns a scan_id immediately.
- GET /api/scan/{scan_id}/stream is a Server-Sent Events endpoint. The background
  task appends events to the scan's log and the SSE route forwards them, so
  late-connecting or reconnecting clients see everything from the start.
- POST /api/scan/{scan_id}/export generates a report in the requested format.
- All state lives in the module-level _scans dict — no database, no cleanup needed
  for a short-lived local process.
"""

import asyncio
import ipaddress
import json
import sys
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncGenerator, Iterable, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel
from starlette.datastructures import Headers

# Resolve src/ on the path so we can import project modules the same way the
# CLI does, regardless of whether the package was pip-installed or run from source.
sys.path.insert(0, str(Path(__file__).parent.parent))

from compliance.coverage import FRAMEWORK_NAMES, framework_coverage
from scanner.discovery import MCPDiscovery
from scanner.analyzer import SecurityAnalyzer
from scanner.reporter import ReportGenerator
from utils import __version__
from utils.transport import public_url

STATIC_DIR = Path(__file__).parent / "static"

# ──────────────────────────────────────────────────────────────────────────────
# Scan state
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class ScanState:
    scan_id: str
    target: str
    fmt: str          # "json" | "html" | "pdf" | "sarif"
    framework: str | None
    status: Literal["pending", "running", "complete", "error"] = "pending"
    # Append-only log of emitted events.
    events: list = field(default_factory=list)
    # Set whenever an event is appended, to wake the SSE route.
    changed: asyncio.Event = field(default_factory=asyncio.Event)
    report_path: str | None = None
    error: str | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    # Cached result payload from the "complete" event — used by history restore.
    result_data: dict | None = None
    # Severity summary — populated on completion for the history list.
    severity_counts: dict = field(default_factory=dict)
    # Raw objects kept for on-demand export in any format.
    _server_info: object = None
    _vulnerabilities: list = field(default_factory=list)
    _results: list = field(default_factory=list)


# Module-level store; keyed by scan_id.
_scans: dict[str, ScanState] = {}
_tasks: set[asyncio.Task] = set()


# ──────────────────────────────────────────────────────────────────────────────
# Request / response models
# ──────────────────────────────────────────────────────────────────────────────

class ScanRequest(BaseModel):
    target: str
    framework: str | None = None
    token: str | None = None
    active: bool = False
    allow_tools: list[str] = []
    insecure: bool = False


class ExportRequest(BaseModel):
    format: str = "json"  # json | html | pdf | sarif


# ──────────────────────────────────────────────────────────────────────────────
# Background scan task
# ──────────────────────────────────────────────────────────────────────────────

async def _run_scan(state: ScanState, request: ScanRequest) -> None:
    """
    Full scan pipeline executed as a background asyncio task.

    Emits SSE events at each phase so the browser can show live progress.
    """

    def emit(event: dict) -> None:
        state.events.append(event)
        state.changed.set()

    state.status = "running"

    try:
        # ── Phase 1: Discovery ────────────────────────────────────────────────
        emit({"type": "phase", "phase": "discovery", "message": "Probing MCP server..."})

        discovery = MCPDiscovery(
            verify_ssl=not request.insecure,
            token=(request.token or "").strip() or None,
            active=request.active,
            allow_tools=request.allow_tools,
        )
        server_info = await discovery.probe_server(request.target)

        if not server_info:
            state.status = "error"
            state.error = "Could not connect to MCP server"
            emit({
                "type": "error",
                "message": "Could not connect to MCP server",
                "detail": discovery.error,
            })
            return

        emit({
            "type": "discovery_result",
            "server": {
                "name": server_info.name or "Unknown",
                "version": server_info.version or "Unknown",
                "url": server_info.url,
                "tools": server_info.tools,
                "resources": server_info.resources,
                "has_authentication": server_info.has_authentication,
                "has_encryption": server_info.has_encryption,
                "login_required": server_info.login_required,
                "protocol_version": server_info.protocol_version,
            },
        })

        # ── Phase 2: Analysis ─────────────────────────────────────────────────
        emit({"type": "phase", "phase": "analysis", "message": "Running security checks..."})

        analyzer = SecurityAnalyzer()
        done = 0

        def report_progress(result) -> None:
            nonlocal done
            done += 1
            emit({
                "type": "progress",
                "checks_done": done,
                "checks_total": len(analyzer.checks),
                "latest_check": result.title,
                "status": result.status,
                "reason": result.reason,
                "latest_finding": result.findings[-1].title if result.findings else None,
            })

        vulnerabilities = await analyzer.scan(server_info, on_result=report_progress)

        # ── Phase 3: Reporting ────────────────────────────────────────────────
        emit({"type": "phase", "phase": "reporting", "message": "Finalising scan..."})

        # Store objects for on-demand export — no format chosen yet.
        state._server_info = server_info
        state._vulnerabilities = vulnerabilities
        state._results = analyzer.results

        # ── Complete ──────────────────────────────────────────────────────────
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for v in vulnerabilities:
            severity_counts[v.severity.value] = severity_counts.get(v.severity.value, 0) + 1

        # Risk score: weight by severity
        weights = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 10, "LOW": 3, "INFO": 1}
        raw = sum(weights.get(s, 0) * c for s, c in severity_counts.items())
        risk_score = min(100, raw)

        compliance_report = framework_coverage(analyzer.results, analyzer.compliance_mapper)

        complete_event = {
            "type": "complete",
            "scan_id": state.scan_id,
            "summary": {**severity_counts, "risk_score": risk_score},
            "vulnerabilities": [_vuln_to_dict(v) for v in vulnerabilities],
            "checks": [r.to_dict() for r in analyzer.results],
            "compliance_report": compliance_report,
            "report_available": False,
            "duration_seconds": (datetime.now(timezone.utc) - state.created_at).total_seconds(),
        }
        emit(complete_event)
        state.result_data = complete_event
        state.severity_counts = severity_counts
        state.status = "complete"

    except Exception as exc:  # noqa: BLE001
        state.status = "error"
        state.error = str(exc)
        emit({"type": "error", "message": "Scan failed", "detail": str(exc)})


def _vuln_to_dict(v) -> dict:
    """Serialize a Vulnerability for the SSE complete event."""
    return {
        "id": v.id,
        "title": v.title,
        "description": v.description,
        "severity": v.severity.value,
        "category": v.category,
        "cwe_id": v.cwe_id,
        "cvss_score": v.cvss_score,
        "evidence": v.evidence,
        "affected_component": v.affected_component,
        "remediation": v.remediation,
        "compliance_frameworks": v.compliance_frameworks,
        "compliance_controls": v.compliance_controls,
    }


# ──────────────────────────────────────────────────────────────────────────────
# SSE generator
# ──────────────────────────────────────────────────────────────────────────────

async def _event_stream(state: ScanState) -> AsyncGenerator[str, None]:
    """
    Async generator that yields SSE-formatted strings.

    Walks through the scan's event log from the start, so a client that connects
    late or reconnects catches up, and ends after a terminal event. Sends a
    keepalive comment every 25 s to prevent proxy timeouts.
    """
    position = 0
    while True:
        while position < len(state.events):
            event = state.events[position]
            position += 1
            yield f"data: {json.dumps(event)}\n\n"
            if event["type"] in ("complete", "error"):
                return
        state.changed.clear()
        try:
            await asyncio.wait_for(state.changed.wait(), timeout=25.0)
        except asyncio.TimeoutError:
            yield ": keepalive\n\n"


# ──────────────────────────────────────────────────────────────────────────────
# App factory
# ──────────────────────────────────────────────────────────────────────────────

class OwnPagesOnly:
    """
    Refuse requests that another website makes through the user's browser.

    With DNS rebinding, a site points its own name at 127.0.0.1 and its pages can
    then read the answers. The browser still sends that name as Host, so only names
    we know are served. An IP address is always fine: rebinding needs a name.
    """

    def __init__(self, app, names: Iterable[str] = ()):
        self.app = app
        self.names = {"localhost", *(name.lower() for name in names)}

    def _is_ours(self, host: str) -> bool:
        try:
            name = urlsplit(f"//{host}").hostname or ""
        except ValueError:
            return False
        if name in self.names:
            return True
        try:
            ipaddress.ip_address(name)
        except ValueError:
            return False
        return True

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            host = headers.get("host", "")
            origin = headers.get("origin")
            if not self._is_ours(host):
                reply = PlainTextResponse(
                    "Unknown host name. If it is yours, start the dashboard with --allow-host.", 403
                )
                return await reply(scope, receive, send)
            if origin is not None and origin.partition("://")[2].lower() != host.lower():
                return await PlainTextResponse("Request from another website.", 403)(scope, receive, send)
        await self.app(scope, receive, send)


def create_app(allowed_hosts: Iterable[str] = ()) -> FastAPI:
    app = FastAPI(title="MCP Security Scanner", docs_url=None, redoc_url=None)
    app.add_middleware(OwnPagesOnly, names=allowed_hosts)

    # ── Static UI ─────────────────────────────────────────────────────────────

    @app.get("/")
    async def index():
        page = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(page.replace("{{version}}", __version__))

    # ── Frameworks list ───────────────────────────────────────────────────────

    @app.get("/api/frameworks")
    async def list_frameworks():
        return {"frameworks": [{"id": k, "label": v} for k, v in FRAMEWORK_NAMES.items()]}

    # ── Scan history list ─────────────────────────────────────────────────────

    @app.get("/api/scans")
    async def list_scans():
        """Return a summary of all scans, newest first."""
        scans = []
        for state in sorted(_scans.values(), key=lambda s: s.created_at, reverse=True):
            scans.append({
                "scan_id": state.scan_id,
                "target": state.target,
                "framework": state.framework,
                "status": state.status,
                "created_at": state.created_at.isoformat(),
                "severity_counts": state.severity_counts,
                "total_findings": sum(state.severity_counts.values()),
                "risk_score": state.result_data["summary"]["risk_score"] if state.result_data else None,
                "error": state.error,
            })
        return {"scans": scans}

    # ── Restore completed scan result ─────────────────────────────────────────

    @app.get("/api/scan/{scan_id}/result")
    async def get_scan_result(scan_id: str):
        state = _scans.get(scan_id)
        if not state:
            raise HTTPException(status_code=404, detail="Scan not found")
        if state.status != "complete" or not state.result_data:
            raise HTTPException(status_code=409, detail="Result not available")
        return state.result_data

    # ── Start scan ────────────────────────────────────────────────────────────

    @app.post("/api/scan", status_code=202)
    async def start_scan(req: ScanRequest):
        scan_id = str(uuid.uuid4())
        state = ScanState(
            scan_id=scan_id,
            target=public_url(req.target),
            fmt="json",   # unused — reports generated on demand via /export
            framework=req.framework,
        )
        _scans[scan_id] = state
        task = asyncio.create_task(_run_scan(state, req))
        # The event loop keeps only a weak reference, so hold on to it ourselves.
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
        return {"scan_id": scan_id}

    # ── Stream progress ───────────────────────────────────────────────────────

    @app.get("/api/scan/{scan_id}/stream")
    async def stream_scan(scan_id: str):
        state = _scans.get(scan_id)
        if not state:
            raise HTTPException(status_code=404, detail="Scan not found")
        return StreamingResponse(
            _event_stream(state),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",  # disable nginx buffering if behind a proxy
            },
        )

    # ── On-demand export (generate report in any format after scan) ───────────

    @app.post("/api/scan/{scan_id}/export")
    async def export_scan(scan_id: str, req: ExportRequest):
        state = _scans.get(scan_id)
        if not state:
            raise HTTPException(status_code=404, detail="Scan not found")
        if state.status != "complete" or not state._server_info:
            raise HTTPException(status_code=409, detail="Scan not complete")

        fmt = req.format if req.format in ("json", "html", "pdf", "sarif") else "json"
        ext_map = {"json": "json", "html": "html", "pdf": "pdf", "sarif": "sarif"}
        ext = ext_map[fmt]
        tmp_dir = tempfile.mkdtemp(prefix="mcp-export-")
        report_path = str(Path(tmp_dir) / f"mcp-scan-{scan_id[:8]}.{ext}")

        reporter = ReportGenerator()
        await reporter.generate(
            server_info=state._server_info,
            vulnerabilities=state._vulnerabilities,
            output_path=report_path,
            format=fmt,
            results=state._results,
        )

        media_types = {
            "json":  "application/json",
            "html":  "text/html",
            "pdf":   "application/pdf",
            "sarif": "application/json",
        }
        return FileResponse(
            path=report_path,
            media_type=media_types[fmt],
            filename=f"mcp-scan-{scan_id[:8]}.{ext}",
        )

    return app
