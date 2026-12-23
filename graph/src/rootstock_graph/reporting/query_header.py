"""What a packaged query says about itself: its comment header and its row limit."""

from __future__ import annotations

import re

from ..cypher import first_cypher_statement

_HEADER_RE = re.compile(
    r"^//\s*(?P<key>Name|Purpose|Category|Severity|Parameters|Attack|Use case|CVE|ATT&CK|Prerequisites|Data gap)\s*:\s*(?P<value>.+)$",
    re.IGNORECASE,
)


def parse_header(cypher: str) -> dict[str, str]:
    """Extract metadata from the comment header of a .cypher file."""
    meta: dict[str, str] = {}
    open_key = ""  # a data gap may run over several comment lines
    for line in cypher.splitlines():
        line = line.strip()
        if not line.startswith("//"):
            if line:  # non-empty, non-comment → stop parsing header
                break
            continue  # blank line → skip
        m = _HEADER_RE.match(line)
        if m:
            open_key = m.group("key").lower().replace(" ", "_")
            meta[open_key] = m.group("value").strip()
        elif open_key == "data_gap" and _is_continuation(line):
            meta[open_key] += " " + line[2:].strip()
        else:
            open_key = ""
    return meta


def _is_continuation(line: str) -> bool:
    text = line[2:].strip()
    return bool(text) and not re.match(r"[A-Za-z&@ ]+:", text)


_FINAL_LIMIT_RE = re.compile(r"\bLIMIT\s+(\d+)\s*$", re.IGNORECASE)


def row_limit(cypher: str) -> int | None:
    match = _FINAL_LIMIT_RE.search(first_cypher_statement(cypher))
    return int(match.group(1)) if match else None


def row_limit_note(query: dict, rows: list) -> str:
    """Say when a result is as long as the query's own LIMIT, else an empty string."""
    limit = query.get("row_limit")
    if limit and len(rows) == limit:
        return f"Query limit of {limit} rows reached; more rows may exist."
    return ""
