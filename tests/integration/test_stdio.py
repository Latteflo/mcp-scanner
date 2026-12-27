"""Scanning servers that the scanner starts itself."""

import json
import shlex
import sys
import time
import uuid
from pathlib import Path

import pytest

from checks.registry import CHECKS
from scanner import MCPDiscovery
from utils import transport
from utils.stdio import display_command
from utils.transport import close, mcp_post

from .test_interfaces import run

HERE = Path(__file__).parent
ROOT = HERE.parent.parent
SDK_SERVER = [
    sys.executable, "-c",
    f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
    "from tests.integration import servers; servers.vulnerable().run(transport='stdio')",
]


def habits(*names):
    return [sys.executable, str(HERE / "stdio_server.py"), *names]


def call(tool, **arguments):
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments}}


@pytest.fixture
async def connect():
    """Start servers, and stop them when the test ends."""
    started = []

    async def start(*names, env=None, active=False):
        discovery = MCPDiscovery(active=active)
        server = await discovery.probe_command(habits(*names), env)
        assert server, discovery.error
        started.append(server)
        return server

    yield start
    for server in started:
        await close(server)


def gone(pid):
    """True if the process ended; one that waits for its parent to notice counts."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] == "Z"
    except OSError:
        return True


# ── Whole scans ───────────────────────────────────────────────────────────────


def test_scan_of_an_sdk_server(tmp_path):
    report = tmp_path / "r.json"
    result = run("scan", "--stdio", shlex.join(SDK_SERVER), "--active", "-f", "json", "-o", report)
    assert result.exit_code == 2, result.output
    checks = {c["check"]: c for c in json.loads(report.read_text())["checks"]}
    assert checks["command-injection"]["status"] == "finding"
    assert checks["path-traversal"]["status"] == "finding"
    for check in CHECKS:
        if check.network_only:
            assert "started locally" in checks[check.key]["reason"]
            assert not checks[check.key]["incomplete"]
    assert not [c for c in checks.values() if c["status"] == "error"]


def test_tools_that_change_something_need_active():
    result = run("scan", "--stdio", shlex.join(SDK_SERVER))
    assert "MCP-INJ-003" not in result.output
    assert "needs --active" in result.output


@pytest.mark.parametrize("options", [
    [], ["--target", "http://x", "--stdio", "x"], ["--target", "http://x", "--env", "A=1"],
    ["--stdio", "x", "--token", "t"], ["--stdio", "x", "--env", "SURELY_NOT_SET"],
    ["--stdio", "'"], ["--stdio", " "],
])
def test_options_that_make_no_sense(options):
    result = run("scan", *options)
    assert result.exit_code == 2 and "Usage:" in result.output


@pytest.mark.parametrize("command, reason", [
    (["surely-no-such-program"], "could not start"),
    ([sys.executable, "-c", "raise SystemExit('no database')"], "exit code 1: no database"),
    ([sys.executable, "-c", "import sys\nfor line in sys.stdin: print(line, flush=True)"],
     "not as an MCP server"),
])
def test_commands_that_are_not_servers(command, reason):
    result = run("scan", "--stdio", shlex.join(command))
    assert result.exit_code == 3
    assert reason in result.output.replace("\n", " ")


def test_secrets_stay_out_of_reports(tmp_path):
    flag, header, variable = (uuid.uuid4().hex for _ in range(3))
    command = shlex.join([*habits(), "--api-key", flag, "--header", f"Authorization: {header}"])
    texts = []
    for fmt in ("json", "html", "sarif"):
        result = run("scan", "--stdio", command, "--env", f"DB_PASSWORD={variable}", "-v",
                     "-f", fmt, "-o", tmp_path / fmt)
        texts += [result.output, (tmp_path / fmt).read_text()]
    assert "Tools: 2" in texts[0]
    for secret in (flag, header, variable):
        assert secret not in "".join(texts)


# ── The process ───────────────────────────────────────────────────────────────


async def test_server_does_not_see_the_users_environment(connect, monkeypatch):
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "private")
    server = await connect(env={"GIVEN": "yes"})
    _, text, _ = await mcp_post(server, call("get_environment"))
    assert "GIVEN" in text and "PATH" in text
    assert "private" not in text


@pytest.mark.parametrize("habit", ["noisy", "asks", "quits"])
async def test_servers_with_odd_manners(connect, habit):
    assert (await connect(habit)).tools == ["get_environment", "search"]


async def test_older_server_that_ignores_the_version_probe(connect, monkeypatch):
    monkeypatch.setattr(transport, "_PROBE_TIMEOUT", 0.5)
    assert (await connect("silent")).protocol_version == "2025-11-25"


@pytest.mark.parametrize("habit, error", [("crashes", ConnectionError), ("hangs", TimeoutError)])
async def test_scan_goes_on_after_a_crash_or_hang(connect, habit, error):
    server = await connect(habit)
    with pytest.raises(error):
        await mcp_post(server, call("search", q="'"), timeout=1)
    status, text, _ = await mcp_post(server, call("search", q="fine"), timeout=5)
    assert status == 200 and "ok" in text


async def test_silence_after_malformed_input_is_not_a_failure(connect):
    server = await connect()
    assert await mcp_post(server, {"jsonrpc": "2.0", "id": 1}, timeout=5) == (200, "", {})
    _, text, _ = await mcp_post(server, call("search", q="x"))
    assert "ok" in text


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="needs /proc")
@pytest.mark.parametrize("habit", ["polite", "hangs"])
async def test_nothing_keeps_running_afterwards(tmp_path, habit):
    pids = tmp_path / "pids"
    server = await MCPDiscovery().probe_command(habits("child", habit), {"PID_FILE": str(pids)})
    if habit == "hangs":
        with pytest.raises(TimeoutError):
            await mcp_post(server, call("search", q="'"), timeout=0.5)
    started = [int(pid) for pid in pids.read_text().split()]
    assert len(started) == 2 and not any(gone(pid) for pid in started)
    await close(server)
    deadline = time.monotonic() + 3
    while not all(gone(pid) for pid in started) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert all(gone(pid) for pid in started)


# ── Display ───────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("command, shown", [
    (["npx", "-y", "@scope/server", "/data"], "npx -y @scope/server /data"),
    (["s", "--api-key", "abc", "x"], "s --api-key *** x"),
    (["s", "--token=abc"], "s --token=***"),
    (["s", "--no-auth", "--port", "1"], "s --no-auth --port 1"),
    (["docker", "run", "-e", "GITHUB_TOKEN=abc", "img:1"], "docker run -e GITHUB_TOKEN=*** img:1"),
    (["r", "--header", "Authorization: Bearer abc"], "r --header Authorization:***"),
    (["s", "postgres://user:pw@db/app?sslkey=1"], "s postgres://db/app"),
    (["s", "ghp_abcdef"], "s ***"),
    (["s", "a\x1b[2Jb"], "s a[2Jb"),
])
def test_display_command_masks_secrets(command, shown):
    assert display_command(command) == shown
