"""Plain-text formatting of Neo4j result values for tables, CSV, and reports."""

from __future__ import annotations

import re
from typing import Any

from ..constants import terminal_safe

_PLAIN_NUMBER_RE = re.compile(r"[+-]?\d+(\.\d+)?([eE][+-]?\d+)?")


def csv_cell(value: Any) -> str:
    """One CSV cell that a spreadsheet will not run as a formula."""
    text = terminal_safe(list_or_str(value, ""))
    formula = text.lstrip().startswith(("=", "+", "-", "@"))
    return f"'{text}" if formula and not _PLAIN_NUMBER_RE.fullmatch(text) else text


def list_or_str(value: Any, none_placeholder: str = " - ") -> str:
    """Convert list values from Neo4j to a comma-separated string."""
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    if value is None:
        return none_placeholder
    return str(value)
