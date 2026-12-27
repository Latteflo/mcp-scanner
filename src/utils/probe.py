"""
Bookkeeping for security probes.

A check that finds nothing has either tested something and seen it hold, or
tested nothing at all. The probe log is how the analyzer tells the two apart.
"""

import html
import json
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable, Iterator, List, Optional, Sequence, Tuple


@dataclass
class ProbeLog:
    """What happened to the requests one check tried to send."""

    answered: int = 0
    failed: int = 0
    last_error: str = ""
    withheld: set[str] = field(default_factory=set)
    skip_reason: str = ""
    incomplete: bool = False


_current: ContextVar[Optional[ProbeLog]] = ContextVar("probe_log", default=None)


@contextmanager
def track_probes() -> Iterator[ProbeLog]:
    """Collect everything sent inside the block into one ProbeLog."""
    log = ProbeLog()
    token = _current.set(log)
    try:
        yield log
    finally:
        _current.reset(token)


def record_answer() -> None:
    if log := _current.get():
        log.answered += 1


def record_failure(error: object) -> None:
    if log := _current.get():
        log.failed += 1
        log.last_error = str(error)


def record_withheld(tool: str) -> None:
    if log := _current.get():
        log.withheld.add(tool)


def skip(reason: str, incomplete: bool = False) -> None:
    """
    Say why a check reached no verdict. Use as ``return skip("...")``.

    ``incomplete`` means it would apply but could not be carried out, as opposed
    to having nothing to test on this server.
    """
    if log := _current.get():
        log.skip_reason = reason
        log.incomplete = incomplete


async def judge_tools(
    tools: Iterable[str], probe: Callable[[str], Awaitable[Tuple[Any, str]]]
) -> List[Any]:
    """
    Probe each tool and return the findings.

    ``probe`` returns (finding, doubt). A doubt says why neither a flaw nor its
    absence could be shown, and keeps the check from passing.
    """
    found, unclear = [], []
    for tool in tools:
        finding, doubt = await probe(tool)
        if finding:
            found.append(finding)
        elif doubt:
            unclear.append(f"{tool} {doubt}")
    if unclear:
        skip("inconclusive: " + "; ".join(unclear), incomplete=True)
    return found


# ── Tool arguments ────────────────────────────────────────────────────────────


def tool_properties(server: Any, tool: str) -> dict:
    schema = server.tool_schemas.get(tool) or {}
    return schema.get("properties") or schema.get("inputSchema", {}).get("properties") or {}


def _accepts_text(definition: Any) -> bool:
    if not isinstance(definition, dict) or "enum" in definition or "const" in definition:
        return False
    kind = definition.get("type")
    if kind == "string" or (isinstance(kind, list) and "string" in kind):
        return True
    return any(_accepts_text(option) for option in definition.get("anyOf", []))


def _placeholder(definition: Any) -> Any:
    """A harmless value that satisfies a parameter we are not testing."""
    if not isinstance(definition, dict):
        return "test"
    if "default" in definition:
        return definition["default"]
    if definition.get("enum"):
        return definition["enum"][0]
    if "const" in definition:
        return definition["const"]
    if definition.get("anyOf"):
        return _placeholder(definition["anyOf"][0])
    kind = definition.get("type")
    if isinstance(kind, list):
        kind = kind[0] if kind else None
    if kind in ("integer", "number"):
        return definition.get("minimum", 1)
    return {"boolean": False, "array": [], "object": {}, "null": None}.get(kind, "test")


def required_arguments(server: Any, tool: str) -> dict:
    """Placeholder values for every required parameter of a tool."""
    props = tool_properties(server, tool)
    required = (server.tool_schemas.get(tool) or {}).get("required") or []
    return {name: _placeholder(props.get(name)) for name in required}


def tool_arguments(
    server: Any, tool: str, payload: str, names: Sequence[str]
) -> Optional[dict]:
    """
    Arguments that deliver ``payload`` to a tool.

    The payload goes into the text parameters whose names are in ``names``, or
    into every text parameter when none match. Other required parameters get
    placeholders, because real servers reject incomplete calls before the tool
    runs. Returns None when the tool takes no text, so there is nothing to test.
    Without a schema, ``names`` is all we have to go on.
    """
    props = tool_properties(server, tool)
    if not props:
        return {name: payload for name in names}
    text = [name for name, definition in props.items() if _accepts_text(definition)]
    if not text:
        return None
    wanted = {name.lower() for name in names}
    targets = [name for name in text if name.lower() in wanted] or text
    return {**required_arguments(server, tool), **{name: payload for name in targets}}


def strip_echo(text: str, payload: str) -> str:
    """Remove copies of our own payload so that an echo is not taken as proof."""
    once = json.dumps(payload)[1:-1]
    twice = json.dumps(once)[1:-1]
    forms = {payload, once, twice, html.escape(payload), json.dumps(payload, ensure_ascii=False)[1:-1]}
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, "")
    return text
