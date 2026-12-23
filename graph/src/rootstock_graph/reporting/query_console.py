"""query_console.py - What the query runner prints around the rows of a query."""

from __future__ import annotations

from ..constants import terminal_safe
from .query_header import row_limit_note


def print_query_header(query: dict) -> None:
    print(f"\n{'─' * 60}")
    print(f"[{query['id']}] {query['name']}")
    print(f"    Category: {query['category']}  |  Severity: {query['severity']}")
    if query["purpose"]:
        print(f"    {query['purpose']}")
    if query.get("cve"):
        print(f"    CVE: {query['cve']}")
    if query.get("mitre_attack"):
        print(f"    ATT&CK: {query['mitre_attack']}")
    print(f"{'─' * 60}")


def print_row_count(query: dict, rows: list[dict]) -> None:
    row_word = "row" if len(rows) == 1 else "rows"
    print(f"\n    {len(rows)} {row_word} returned.")
    if note := row_limit_note(query, rows):
        print(f"    {note}")


def print_empty_query_result(
    query: dict,
    completeness_verified: bool,
    completeness_reason: str,
) -> None:
    """No rows never counts as a clean result: the graph cannot prove what was collected."""
    print("    (no results)")
    if completeness_verified:
        print("    No rows returned. This does not show that nothing is exposed.")
    else:
        reason = terminal_safe(completeness_reason)
        print(f"    No rows returned; graph completeness not verified ({reason}).")
    for label, key in (("Prerequisites", "prerequisites"), ("Data gap", "data_gap")):
        if query.get(key):
            print(f"    {label}: {query[key]}")
