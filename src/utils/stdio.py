"""
MCP over stdio: the server is a program that we start and talk to through pipes.

Messages are single lines of JSON-RPC. One process serves the whole scan, unless
a probe crashes or hangs it; then the transport starts a new one.
"""

import asyncio
import json
import os
import re
import signal
from typing import Any, Dict, Sequence

from .network import MAX_BODY_BYTES
from .text import printable

# What a server needs to run. The rest of the user's environment is likely to hold
# credentials, and a server under test has no business reading them.
_INHERITED = (
    "HOME", "LANG", "LC_ALL", "LOGNAME", "PATH", "SHELL", "TERM", "TMPDIR", "USER",
    # Where to find Docker and Podman, for servers that run in a container
    "DOCKER_CONTEXT", "DOCKER_HOST", "XDG_RUNTIME_DIR",
    # Windows
    "APPDATA", "COMSPEC", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "PATHEXT", "PROGRAMFILES",
    "SYSTEMDRIVE", "SYSTEMROOT", "TEMP", "TMP", "USERNAME", "USERPROFILE",
)
_STDERR_KEPT = 4000
# How long to wait for an answer to something that is not valid JSON-RPC. Without
# an HTTP status to send, servers may rightly stay silent.
_MALFORMED_WAIT = 1.5

_SENSITIVE = re.compile(r"key|token|secret|passw|auth|credential|bearer", re.IGNORECASE)
_KNOWN_TOKEN = re.compile(r"^(sk-|gh[pousr]_|github_pat_|xox[a-z]-|AKIA|eyJ)")
_URL = re.compile(r"(\w[\w+.-]*://)(?:[^/\s@]*@)?([^\s?#]*)\S*")


def display_command(command: Sequence[str]) -> str:
    """The command as text for reports, with everything that looks secret masked."""
    shown = []
    hide_next = False
    for arg in command:
        name, separator, _ = arg.partition("=")
        if not separator:
            name, separator, _ = arg.partition(":")
        is_flag = arg.startswith("-")
        if hide_next and not is_flag or _KNOWN_TOKEN.match(arg):
            text = "***"
        elif separator and _SENSITIVE.search(name) and "/" not in name:
            text = f"{name}{separator}***"
        else:
            text = _URL.sub(r"\1\2", arg)
        hide_next = is_flag and not separator and bool(_SENSITIVE.search(arg))
        shown.append(text)
    return printable(" ".join(shown))


class StdioProcess:
    """A running MCP server and the pipes to it."""

    def __init__(self, process: asyncio.subprocess.Process):
        self._process = process
        self._lock = asyncio.Lock()
        self._last_id = 0
        self._broken = False
        self._stderr = b""
        self._stderr_task = asyncio.create_task(self._collect_stderr())

    @classmethod
    async def start(cls, command: Sequence[str], env: Dict[str, str]) -> "StdioProcess":
        inherited = {name: os.environ[name] for name in _INHERITED if name in os.environ}
        try:
            process = await asyncio.create_subprocess_exec(
                *command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={**inherited, **env},
                limit=MAX_BODY_BYTES,
                # A group of its own, so that close() also reaches what it starts.
                start_new_session=True,
            )
        except (OSError, ValueError) as e:
            reason = getattr(e, "strerror", None) or str(e)
            raise ConnectionError(f"could not start '{command[0]}': {reason}") from None
        return cls(process)

    @property
    def usable(self) -> bool:
        return not self._broken and self._process.returncode is None

    async def last_words(self) -> str:
        """The last line on stderr of a server that stopped, usually the reason why."""
        await asyncio.wait([self._stderr_task], timeout=0.5)
        lines = [line for line in self._stderr.decode(errors="replace").splitlines() if line.strip()]
        return printable(lines[-1].strip())[:300] if lines else ""

    async def _collect_stderr(self) -> None:
        # Has to be read even if nobody looks at it: a full pipe blocks the server.
        assert self._process.stderr
        while chunk := await self._process.stderr.read(4096):
            self._stderr = (self._stderr + chunk)[-_STDERR_KEPT:]

    async def _write(self, message: dict) -> None:
        assert self._process.stdin
        try:
            self._process.stdin.write(json.dumps(message).encode() + b"\n")
            await self._process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            await self._stopped()

    async def _stopped(self) -> None:
        self._broken = True
        try:
            code = await asyncio.wait_for(self._process.wait(), 1)
        except asyncio.TimeoutError:
            raise ConnectionError("the server closed its output") from None
        raise ConnectionError(f"the server stopped with exit code {code}")

    async def notify(self, method: str) -> None:
        async with self._lock:
            await self._write({"jsonrpc": "2.0", "method": method})

    async def request(self, payload: dict, timeout: float, patient: bool = False) -> str:
        """
        Send one request and return the reply as text.

        After a timeout the server may be stuck, so it is not used again, unless
        ``patient``. A malformed request may stay unanswered; that returns "".
        """
        async with self._lock:
            # Checks reuse IDs. With unique ones, a late reply cannot be mistaken
            # for the answer to a later request.
            self._last_id += 1
            malformed = not isinstance(payload.get("method"), str)
            try:
                return await asyncio.wait_for(
                    self._exchange({**payload, "id": self._last_id}),
                    min(timeout, _MALFORMED_WAIT) if malformed else timeout,
                )
            except asyncio.TimeoutError:
                if malformed:
                    return ""
                self._broken = not patient
                raise TimeoutError("request timed out") from None
            except asyncio.CancelledError:
                self._broken = True
                raise

    async def _exchange(self, message: dict) -> str:
        assert self._process.stdout
        await self._write(message)
        while True:
            try:
                line = await self._process.stdout.readline()
            except ValueError:
                self._broken = True
                raise ConnectionError(
                    f"reply larger than {MAX_BODY_BYTES // 1024**2} MB"
                ) from None
            if not line:
                await self._stopped()
            try:
                reply = json.loads(line)
            except ValueError:
                continue  # Log output that went to stdout by mistake.
            if not isinstance(reply, dict):
                continue
            if "method" in reply:
                if "id" in reply:
                    await self._refuse(reply)
            elif ("result" in reply or "error" in reply) and reply.get("id") in (
                message["id"], None
            ):
                return line.decode(errors="replace").strip()

    async def _refuse(self, request: dict) -> None:
        """Answer a request from the server, which might otherwise wait forever."""
        answer: Dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        if request["method"] == "ping":
            answer["result"] = {}
        else:
            answer["error"] = {"code": -32601, "message": "Method not found"}
        await self._write(answer)

    def _signal(self, name: str) -> None:
        try:
            if hasattr(os, "killpg"):
                os.killpg(self._process.pid, getattr(signal, name))
            else:
                self._process.kill()
        except (ProcessLookupError, PermissionError):
            pass

    async def _wait(self, seconds: float) -> bool:
        try:
            await asyncio.wait_for(self._process.wait(), seconds)
            return True
        except asyncio.TimeoutError:
            return False

    async def close(self) -> None:
        """Stop the server and everything it started."""
        was_stuck, self._broken = self._broken, True
        try:
            if self._process.stdin:
                self._process.stdin.close()
            # The orderly way is to close stdin. A server that hangs will not notice.
            if was_stuck or not await self._wait(2):
                self._signal("SIGTERM")
                await self._wait(1)
        finally:
            self._signal("SIGKILL")
            await self._process.wait()
            self._stderr_task.cancel()
