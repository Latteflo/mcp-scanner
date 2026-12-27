"""
Making text from a scanned server safe to show.

Server names, tool names and replies are chosen by the server, which may be
hostile. Shown as they are, they could run scripts in an HTML report, rewrite the
terminal or break the PDF.
"""

import html
import re
from typing import Any, TypeVar

from pydantic import BaseModel
from rich.markup import escape

Model = TypeVar("Model", bound=BaseModel)

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def printable(text: Any) -> str:
    """Drop control characters, including terminal escapes and text reversal."""
    return _CONTROL.sub("", str(text))


def for_terminal(text: Any) -> str:
    """Safe to pass to rich, which would otherwise interpret [markup]."""
    return escape(printable(text))


def for_markup(model: Model, limit: int = 2000) -> Model:
    """Copy a model with all its text escaped for HTML (and ReportLab markup)."""

    def clean(value: Any) -> Any:
        if type(value) is str:
            text = printable(value)
            return html.escape(text if len(text) <= limit else text[:limit] + " …")
        if isinstance(value, list):
            return [clean(item) for item in value]
        return value

    return model.model_copy(update={k: clean(getattr(model, k)) for k in type(model).model_fields})
