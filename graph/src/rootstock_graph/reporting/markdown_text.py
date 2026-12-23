"""Markdown escaping and tables for report text."""

from __future__ import annotations

import html as html_mod
import re

from .value_format import list_or_str

# Characters that start emphasis, strikethrough, code, links, images, headings or columns.
_MARKDOWN_CONTROL_RE = re.compile(r"([\\`*_\[\]|#~])")


def escape_report_value(value: object) -> str:
    """Escape an untrusted value so it stays inline text in Markdown and HTML reports."""
    text = " ".join(list_or_str(value).splitlines())
    text = _MARKDOWN_CONTROL_RE.sub(r"\\\1", text)
    return html_mod.escape(text, quote=True)


def code_span(value: object) -> str:
    """A value as inline code, where escapes would show and HTML is already inert."""
    text = " ".join(list_or_str(value).splitlines()).replace("`", "'")
    return f"`{text}`"


def escape_keeping_code(text: str) -> str:
    """Escape one of our own rule texts but keep its backtick commands as code."""
    parts = text.split("`")
    if len(parts) % 2 == 0:  # an unpaired backtick: nothing here is a command
        return escape_report_value(text)
    return "".join(
        code_span(part) if index % 2 else escape_report_value(part)
        for index, part in enumerate(parts)
    )


def markdown_table(headers: list[str], rows: list[list]) -> str:
    """A table without padding or number parsing; cells must already be escaped.

    Padding every cell to the widest one multiplies the report size, and number
    parsing turns version 5.10 into 5.1.
    """
    lines = [_table_line(headers), "|" + "---|" * len(headers)]
    lines.extend(_table_line(row) for row in rows)
    return "\n".join(lines)


def _table_line(cells: list) -> str:
    return "| " + " | ".join(str(cell) for cell in cells) + " |"
