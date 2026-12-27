"""
Which tools a scan may call.

Calling a tool on a live server can send email, delete records or run commands,
and nothing the server says can rule that out: a name may be unknown to us, and
the server under test chooses its own labels. So the user decides. No tool is
called unless they name it (--allow-tool) or allow all of them (--active).
"""

import re
from typing import Any

_READING = {
    "get", "list", "read", "search", "find", "fetch", "query", "lookup", "describe",
    "view", "show", "browse", "retrieve", "summarize", "count", "validate", "parse",
    "info", "status", "echo", "download",
}

_CHANGING = {
    "write", "create", "delete", "remove", "update", "patch", "put", "post", "send",
    "email", "notify", "upload", "publish", "deploy", "commit", "push", "modify",
    "edit", "set", "mark", "clear", "reset", "insert", "drop", "move", "rename",
    "add", "execute", "exec", "run", "shell", "command", "invoke", "trigger",
    "schedule", "start", "stop", "restart", "kill", "cancel", "approve", "pay",
    "buy", "order", "transfer", "install", "save", "store", "append", "replace",
    "grant", "revoke", "merge", "close", "enable", "disable", "purge", "archive",
    "wipe", "destroy", "truncate", "erase", "terminate", "overwrite", "flush", "prune",
}


def words(name: str) -> list[str]:
    """The words of a tool name, however it joins them: get_user, getUser, get-user."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return re.findall(r"[a-z]+", spaced.lower())


def may_call(server: Any, tool: str) -> bool:
    """True if the user allowed calls to this tool."""
    return server.active_probing or tool in server.allowed_tools


def looks_mutating(server: Any, tool: str) -> bool:
    """
    True when the tool is named, or describes itself, as one that changes something.

    A guess, only good for extra care with tools the user already allowed. The
    server's claim to be read-only is not believed over a name that disagrees.
    """
    annotations = server.tool_annotations.get(tool) or {}
    return (
        annotations.get("readOnlyHint") is False
        or bool(annotations.get("destructiveHint"))
        or not _CHANGING.isdisjoint(words(tool))
    )


def looks_reading(tool: str) -> bool:
    """True when the name of the tool says that it reads."""
    return not _READING.isdisjoint(words(tool))
