"""Shared normalization for graph-query result collections."""

from __future__ import annotations


def query_rows(query_results: dict[str, list[dict] | str], filename: str) -> list[dict]:
    """Return rows for a successful query, treating errors as no rows."""
    result = query_results.get(filename, [])
    return result if isinstance(result, list) else []


def weak_posture_rows(query_results: dict[str, list[dict] | str]) -> list[dict]:
    """Query 64 rows with a finding; rows that only list unread settings score 0."""
    rows = query_rows(query_results, "64-weak-physical-posture.cypher")
    return [row for row in rows if (row.get("weakness_score") or 0) > 0]
