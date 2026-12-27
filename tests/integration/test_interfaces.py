"""The command line, the dashboard and the reports, end to end."""

import json

import aiohttp
import pytest
import trustme
from click.testing import CliRunner

from src.main import cli
from checks.registry import CHECKS
from web.app import create_app

from . import servers
from .servers import running

FORMATS = ("json", "html", "pdf", "sarif")


def run(*args, **options):
    result = CliRunner().invoke(cli, [str(a) for a in args], **options)
    assert not isinstance(result.exception, Exception) or isinstance(result.exception, SystemExit)
    return result


@pytest.fixture(scope="module")
def vulnerable_url():
    with running(servers.vulnerable().streamable_http_app()) as base:
        yield base + "/mcp"


# ── Exit codes ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("command", ["scan", "compliance"])
def test_exit_codes(command, vulnerable_url):
    assert run(command, "-t", vulnerable_url).exit_code == 2
    unreachable = run(command, "-t", "http://127.0.0.1:1/mcp")
    assert unreachable.exit_code == 3
    assert "connection failed" in unreachable.output
    with running(servers.web_page()) as base:
        assert run(command, "-t", base).exit_code == 3


def test_exit_code_when_checks_could_not_finish(tmp_path):
    app = servers.with_rate_limit(servers.safe().streamable_http_app(), limit=10)
    baseline = tmp_path / "known.json"
    baseline.write_text(json.dumps([i for c in CHECKS for i in c.ids]))
    with running(app) as base:
        result = run("scan", "-t", base + "/mcp", "--baseline", baseline)
    assert "No findings" in result.output
    assert result.exit_code == 3


def test_active_scan_through_the_cli(vulnerable_url):
    assert "Command Injection" not in run("scan", "-t", vulnerable_url).output
    assert "Command Injection" in run("scan", "-t", vulnerable_url, "--active").output


def test_token_from_the_environment():
    app = servers.with_login(servers.safe().streamable_http_app(), lambda t: t == "tok3n")
    with running(app) as base:
        assert "use --token" in run("scan", "-t", base + "/mcp").output
        result = run("scan", "-t", base + "/mcp", env={"MCP_TOKEN": "tok3n"})
    assert "Tools: 5" in result.output
    assert "tok3n" not in result.output


def test_untrusted_certificate(tmp_path):
    certificate, report = tmp_path / "cert.pem", tmp_path / "r.json"
    trustme.CA().issue_cert("127.0.0.1").private_key_and_cert_chain_pem.write_to_path(certificate)
    with running(servers.safe().streamable_http_app(), certificate) as base:
        refused = run("scan", "-t", base + "/mcp")
        run("scan", "-t", base + "/mcp", "--insecure", "-f", "json", "-o", report)
    assert refused.exit_code == 3
    assert "--insecure" in refused.output
    tls = next(c for c in json.loads(report.read_text())["checks"] if c["check"] == "tls")
    assert tls["findings"] == ["MCP-TLS-002"]


# ── Baseline ──────────────────────────────────────────────────────────────────


def test_baseline_can_be_used_and_renewed_in_one_run(vulnerable_url, tmp_path):
    first, second = tmp_path / "1.json", tmp_path / "2.json"
    run("scan", "-t", vulnerable_url, "--save-baseline", first)
    result = run("scan", "-t", vulnerable_url, "--baseline", first, "--save-baseline", second)
    assert result.exit_code == 0
    saved = [json.loads(p.read_text())["findings"] for p in (first, second)]
    assert saved[0] == saved[1] != []


# ── Reports ───────────────────────────────────────────────────────────────────


def test_reports_list_what_was_not_tested(vulnerable_url, tmp_path):
    for fmt in FORMATS:
        run("scan", "-t", vulnerable_url, "-f", fmt, "-o", tmp_path / f"r.{fmt}")
    report = json.loads((tmp_path / "r.json").read_text())
    assert [c["check"] for c in report["checks"]] == [c.key for c in CHECKS]
    assert report["total_checks"] == len(CHECKS)
    assert sum(report[k] for k in ("passed_checks", "failed_checks", "skipped_checks", "error_checks")) == len(CHECKS)

    skipped = next(c for c in report["checks"] if c["check"] == "command-injection")
    assert skipped["status"] == "skipped" and skipped["incomplete"]
    assert "needs --allow-tool or --active" in (tmp_path / "r.html").read_text()
    sarif = json.loads((tmp_path / "r.sarif").read_text())["runs"][0]
    notes = [n["message"]["text"] for n in sarif["invocations"][0]["toolExecutionNotifications"]]
    assert any("needs --allow-tool" in n for n in notes)
    assert (tmp_path / "r.pdf").read_bytes().startswith(b"%PDF")


def test_secrets_stay_out_of_reports_and_output(tmp_path):
    app = servers.with_login(
        servers.with_api_key(servers.vulnerable().streamable_http_app(), "urlsecret"),
        lambda t: t == "toksecret",
    )
    with running(app) as base:
        target = f"{base}/mcp?key=urlsecret"
        common = ("-t", target, "--token", "toksecret", "--active", "-v")
        outputs = [run("scan", *common, "-f", f, "-o", tmp_path / f"s.{f}").output for f in FORMATS]
        outputs += [run("compliance", *common, "-f", f, "-o", tmp_path / f"c.{f}").output
                    for f in ("json", "markdown", "terminal")]
    assert all("Tools: 3" in o for o in outputs)
    written = [p.read_bytes() for p in tmp_path.iterdir()]
    assert len(written) == 6
    for text in [o.encode() for o in outputs] + written:
        assert b"urlsecret" not in text and b"toksecret" not in text


def test_hostile_server_cannot_inject_into_reports(tmp_path):
    with running(servers.hostile()) as base:
        for fmt in FORMATS:
            result = run("scan", "-t", base + "/mcp", "--active", "-f", fmt, "-o", tmp_path / f"r.{fmt}")
            assert result.exit_code == 2, result.output
            assert "\x1b[2J" not in result.output
        for fmt in ("terminal", "markdown"):
            result = run("compliance", "-t", base + "/mcp", "--active", "-f", fmt, "-o", tmp_path / "r.md")
            assert result.exit_code == 2, result.output
            assert "\x1b[2J" not in result.output
    html = (tmp_path / "r.html").read_text()
    assert "<img" not in html and "&lt;img" in html
    assert "\\<img" in (tmp_path / "r.md").read_text()


def test_framework_option_limits_the_report(vulnerable_url, tmp_path):
    path = tmp_path / "c.json"
    run("compliance", "-t", vulnerable_url, "-fw", "SOC2", "-f", "json", "-o", path)
    report = json.loads(path.read_text())
    assert list(report["framework_coverage"]) == ["SOC2"]
    assert set(report["compliance_summary"]) <= {"SOC2"}


# ── Plugins ───────────────────────────────────────────────────────────────────


def test_example_plugin_runs(vulnerable_url):
    result = run("scan", "-t", vulnerable_url, "--plugin-dir", "plugins")
    assert "PLUGIN-HEADERS-001" in result.output


def test_broken_or_missing_plugins_stop_the_scan(vulnerable_url, tmp_path):
    (tmp_path / "bad.py").write_text("import does_not_exist")
    for directory in (tmp_path, tmp_path / "missing"):
        assert run("scan", "-t", vulnerable_url, "--plugin-dir", directory).exit_code == 3


# ── Dashboard ─────────────────────────────────────────────────────────────────


async def dashboard_scan(http, ui, **request):
    async with http.post(ui + "/api/scan", json=request) as response:
        scan_id = (await response.json())["scan_id"]
    events = []
    async with http.get(f"{ui}/api/scan/{scan_id}/stream") as response:
        async for line in response.content:
            if line.startswith(b"data: "):
                events.append(json.loads(line[6:]))
    return scan_id, events


async def test_dashboard_runs_the_same_checks_as_the_cli(vulnerable_url):
    with running(create_app()) as ui:
        async with aiohttp.ClientSession() as http:
            scan_id, events = await dashboard_scan(http, ui, target=vulnerable_url)
            progress = [e for e in events if e["type"] == "progress"]
            assert [e["latest_check"] for e in progress] == [c.title for c in CHECKS]
            assert progress[-1]["checks_done"] == progress[-1]["checks_total"] == len(CHECKS)

            final = events[-1]
            assert final["type"] == "complete"
            assert len(final["checks"]) == len(CHECKS)
            controls = [c for f in final["compliance_report"].values() for c in f["controls"]["not_tested"]]
            assert any("needs --allow-tool" in r for c in controls for r in c["reasons"])

            for fmt in FORMATS:
                async with http.post(f"{ui}/api/scan/{scan_id}/export", json={"format": fmt}) as response:
                    assert response.status == 200 and await response.read()


async def test_dashboard_options_and_secrets():
    app = servers.with_login(
        servers.with_api_key(servers.vulnerable().streamable_http_app(), "urlsecret"),
        lambda t: t == "toksecret",
    )
    with running(app) as base, running(create_app()) as ui:
        async with aiohttp.ClientSession() as http:
            _, events = await dashboard_scan(
                http, ui, target=f"{base}/mcp?key=urlsecret", token="toksecret", active=True)
            found = {v["id"] for v in events[-1]["vulnerabilities"]}
            assert "MCP-INJ-003" in found and "MCP-AUTH-001" not in found
            async with http.get(ui + "/api/scans") as response:
                history = await response.text()
    assert "secret" not in history + json.dumps(events)


async def test_dashboard_says_why_it_could_not_connect():
    with running(create_app()) as ui:
        async with aiohttp.ClientSession() as http:
            _, events = await dashboard_scan(http, ui, target="http://127.0.0.1:1/mcp")
    assert events[-1]["type"] == "error"
    assert "connection failed" in events[-1]["detail"]
