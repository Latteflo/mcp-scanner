"""
Which tools may be called during a normal scan.

Calling a tool on a live server can send email, delete records or run commands.
Unless the user opts in with --active, only tools that look read-only are called.
"""

import re
from typing import Any

_READING = {
    "get", "list", "read", "search", "find", "fetch", "query", "lookup", "describe",
    "view", "show", "browse", "retrieve", "summarize", "count", "validate", "parse",
    "info", "status", "echo",
}

_CHANGING = {
    "write", "create", "delete", "remove", "update", "patch", "put", "post", "send",
    "email", "notify", "upload", "publish", "deploy", "commit", "push", "modify",
    "edit", "set", "mark", "clear", "reset", "insert", "drop", "move", "rename",
    "add", "execute", "exec", "run", "shell", "command", "invoke", "trigger",
    "schedule", "start", "stop", "restart", "kill", "cancel", "approve", "pay",
    "buy", "order", "transfer", "install", "save", "store", "append", "replace",
    "grant", "revoke", "merge", "close", "enable", "disable", "purge", "archive",
}


def words(name: str) -> list[str]:
    """The words of a tool name, however it joins them: get_user, getUser, get-user."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return re.findall(r"[a-z]+", spaced.lower())


def looks_mutating(server: Any, tool: str) -> bool:
    """True when the tool itself says, or is named as if, it changes something."""
    annotations = server.tool_annotations.get(tool) or {}
    if annotations.get("readOnlyHint") is not None:
        return not annotations["readOnlyHint"]
    return bool(annotations.get("destructiveHint")) or not _CHANGING.isdisjoint(words(tool))


def is_mutating(server: Any, tool: str) -> bool:
    """
    True unless there is a reason to believe the tool only reads.

    The server's own annotations win. Without them we go by the name, and a
    name that says nothing counts as mutating.
    """
    if looks_mutating(server, tool):
        return True
    declared = (server.tool_annotations.get(tool) or {}).get("readOnlyHint")
    return declared is None and _READING.isdisjoint(words(tool))


def may_call(server: Any, tool: str) -> bool:
    return server.active_probing or not is_mutating(server, tool)
