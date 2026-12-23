"""
rootstock-graph-query - Rootstock Interactive Query Runner

CLI:
  rootstock-graph-query --neo4j bolt://... --list
  rootstock-graph-query --neo4j bolt://... --run 01
  rootstock-graph-query --neo4j bolt://... --run all
  rootstock-graph-query --neo4j bolt://... --run 02 --param target_service=kTCCServiceCamera
  rootstock-graph-query --neo4j bolt://... --run 07 --format json
  rootstock-graph-query --neo4j bolt://... --run 16 --format csv

Query metadata is parsed from the comment header in each .cypher file:
  // Name: <name>
  // Purpose: <purpose>
  // Category: <Red Team|Blue Team|Forensic>
  // Severity: <Critical|High|Informational>
  // Parameters: <param list or 'none'>
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import io
import json
import sys
from typing import Any

from tabulate import tabulate

from ..constants import DEFAULT_PARAMS, terminal_safe
from ..paths import package_resource_dir
from ..cypher import first_cypher_statement, run_query
from .query_console import print_empty_query_result, print_query_header, print_row_count
from .query_header import parse_header, row_limit
from .value_format import csv_cell, list_or_str

try:
    from neo4j.exceptions import Neo4jError
except ImportError:

    class Neo4jError(Exception):
        pass


# ── Query Discovery ───────────────────────────────────────────────────────────

QUERIES_DIR = package_resource_dir("queries")


def discover_queries() -> list[dict]:
    """
    Scan QUERIES_DIR for all .cypher files and return a sorted list of
    query descriptors (id, filename, metadata, and Cypher body).
    """
    queries: list[dict] = []
    for path in sorted(QUERIES_DIR.iterdir(), key=lambda entry: entry.name):
        if not path.name.endswith(".cypher"):
            continue
        stem = path.stem  # e.g., "01-injectable-fda-apps"
        qid = stem.split("-")[0]  # e.g., "01"
        cypher = path.read_text(encoding="utf-8")
        meta = parse_header(cypher)
        queries.append(
            {
                "id": qid,
                "filename": path.name,
                "path": path,
                "cypher": cypher,
                "name": meta.get("name", stem),
                "purpose": meta.get("purpose", ""),
                "category": meta.get("category", "Unknown"),
                "severity": meta.get("severity", "Unknown"),
                "parameters": meta.get("parameters", "none"),
                "cve": meta.get("cve", ""),
                "mitre_attack": meta.get("att&ck", ""),
                "prerequisites": meta.get("prerequisites", ""),
                "data_gap": meta.get("data_gap", ""),
                "row_limit": row_limit(cypher),
            }
        )
    return queries


def find_query(queries: list[dict], query_id: str) -> dict | None:
    """Find a query by its numeric ID prefix (e.g. '01', '1')."""
    normalized = query_id.zfill(2)
    for q in queries:
        if q["id"] == normalized or q["id"] == query_id:
            return q
    return None


# ── Query Execution ───────────────────────────────────────────────────────────


def _coerce_param_value(value: str, default: object) -> int | float | str:
    """Convert only where the default is a number; names and ids stay text."""
    if not isinstance(default, int | float):
        return value
    return type(default)(value)


def _parse_params(param_args: list[str]) -> dict[str, Any]:
    """
    Parse --param key=value arguments into a dict suitable for neo4j driver.
    Raises ValueError for malformed, unknown or non-numeric values.
    """
    params: dict[str, Any] = {}
    for arg in param_args:
        key, separator, value = arg.partition("=")
        if not separator:
            raise ValueError(f"malformed --param '{arg}' (expected key=value)")
        if key not in DEFAULT_PARAMS:
            raise ValueError(f"unknown --param '{key}' (known: {', '.join(DEFAULT_PARAMS)})")
        try:
            params[key] = _coerce_param_value(value, DEFAULT_PARAMS[key])
        except ValueError:
            raise ValueError(f"--param {key} needs a whole number, got '{value}'") from None
    return params


# ── Output Formatters ─────────────────────────────────────────────────────────


def format_table(rows: list[dict]) -> str:
    if not rows:
        return "(no results)"
    keys = list(rows[0].keys())
    table_rows = [[terminal_safe(list_or_str(row.get(key), "")) for key in keys] for row in rows]
    headers = [terminal_safe(key) for key in keys]
    return tabulate(table_rows, headers=headers, tablefmt="simple", disable_numparse=True)


def format_json(rows: list[dict]) -> str:
    return json.dumps(_json_rows(rows), indent=2, default=str)


def _json_rows(rows: list[dict]) -> list[dict]:
    # Convert lists to strings for JSON serialisation consistency
    return [
        {k: (list(v) if isinstance(v, (list, tuple)) else v) for k, v in row.items()}
        for row in rows
    ]


def format_csv(rows: list[dict]) -> str:
    if not rows:
        return ""
    buf = io.StringIO()
    headers = list(rows[0].keys())
    writer = csv.DictWriter(buf, fieldnames=headers, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({k: csv_cell(v) for k, v in row.items()})
    return buf.getvalue()


FORMATTERS = {
    "table": format_table,
    "json": format_json,
    "csv": format_csv,
}


def graph_completeness(session) -> tuple[bool, str]:
    """Return whether every imported scan is complete enough for positive empty results."""
    try:
        rows = _import_metadata_rows(session)
    except Neo4jError as exc:
        return False, f"metadata unavailable: {exc}"

    if not rows:
        return False, "no import metadata"

    for row in rows:
        metadata = dict(row)
        if not _import_metadata_is_complete(metadata):
            host = metadata.get("hostname") or "unknown host"
            return False, f"{host}: " + ", ".join(_import_metadata_reasons(metadata))
    return True, ""


def _import_metadata_rows(session) -> list:
    return list(
        session.run(
            """
            MATCH (c:Computer)
            RETURN c.hostname AS hostname,
                   c.import_status AS import_status,
                   c.collection_error_count AS collection_error_count,
                   c.tcc_grants_skipped AS tcc_grants_skipped
            ORDER BY c.scanned_at DESC
            """
        )
    )


def _import_metadata_is_complete(metadata: dict) -> bool:
    return (
        metadata.get("import_status") == "complete"
        and not _collection_error_count(metadata)
        and not _tcc_grants_skipped(metadata)
    )


def _import_metadata_reasons(metadata: dict) -> list[str]:
    reasons = []
    import_status = metadata.get("import_status")
    if import_status != "complete":
        reasons.append(f"import_status={import_status or 'unknown'}")
    collection_error_count = _collection_error_count(metadata)
    if collection_error_count:
        reasons.append(f"collection_errors={collection_error_count}")
    tcc_grants_skipped = _tcc_grants_skipped(metadata)
    if tcc_grants_skipped:
        reasons.append(f"tcc_grants_skipped={tcc_grants_skipped}")
    return reasons


def _collection_error_count(metadata: dict) -> int:
    return metadata.get("collection_error_count") or 0


def _tcc_grants_skipped(metadata: dict) -> int:
    return metadata.get("tcc_grants_skipped") or 0


# ── List Command ──────────────────────────────────────────────────────────────

_CATEGORY_COLOURS = {
    "Red Team": "\033[91m",  # red
    "Blue Team": "\033[94m",  # blue
    "Forensic": "\033[93m",  # yellow
    "Unknown": "\033[0m",
}
_RESET = "\033[0m"

_SEVERITY_COLOURS = {
    "Critical": "\033[91m",
    "High": "\033[93m",
    "Informational": "\033[92m",
    "Unknown": "\033[0m",
}


def cmd_list(queries: list[dict], use_colour: bool = True) -> None:
    """Print a formatted table of all queries."""
    rows = []
    for q in sorted(queries, key=lambda x: x["id"]):
        cat_colour = _CATEGORY_COLOURS.get(q["category"], "") if use_colour else ""
        sev_colour = _SEVERITY_COLOURS.get(q["severity"], "") if use_colour else ""
        reset = _RESET if use_colour else ""
        rows.append(
            [
                q["id"],
                q["name"],
                f"{cat_colour}{q['category']}{reset}",
                f"{sev_colour}{q['severity']}{reset}",
                q["parameters"] if q["parameters"] != "none" else " - ",
            ]
        )

    print(
        tabulate(
            rows,
            headers=["ID", "Name", "Category", "Severity", "Parameters"],
            tablefmt="simple",
            disable_numparse=True,
        )
    )
    print(f"\n{len(queries)} queries in {QUERIES_DIR}")


# ── Run Command ───────────────────────────────────────────────────────────────


def cmd_run(
    driver,
    queries: list[dict],
    query_id: str,
    params: dict,
    output_format: str,
) -> int:
    """
    Run one or all queries.
    Returns exit code (0 = success, 1 = at least one failure).
    """
    targets = _run_targets(queries, query_id)
    if targets is None:
        return 1

    exit_code = 0
    formatter = FORMATTERS.get(output_format, format_table)

    # Several results need one document, so they are printed together at the end.
    collected: dict[str, list[dict]] | None = (
        {} if len(targets) > 1 and formatter in (format_json, format_csv) else None
    )

    with driver.session() as session:
        completeness_verified, completeness_reason = graph_completeness(session)
        for q in targets:
            if not _run_one_query(
                session,
                q,
                params,
                formatter,
                completeness_verified,
                completeness_reason,
                collected=collected,
            ):
                exit_code = 1

    if collected is not None:
        _print_collected(collected, formatter)
    return exit_code


def _print_collected(collected: dict[str, list[dict]], formatter) -> None:
    """One JSON object keyed by query id, or CSV tables separated by an empty line."""
    if formatter is format_json:
        document = {query_id: _json_rows(rows) for query_id, rows in collected.items()}
        print(json.dumps(document, indent=2, default=str))
    else:
        print("\n".join(format_csv(rows) for rows in collected.values() if rows), end="")


def _run_targets(queries: list[dict], query_id: str) -> list[dict] | None:
    if query_id == "all":
        return sorted(queries, key=lambda x: x["id"])
    query = find_query(queries, query_id)
    if query is None:
        print(f"Error: no query found with ID '{query_id}'", file=sys.stderr)
        print("Use --list to see available query IDs.", file=sys.stderr)
        return None
    return [query]


def _run_one_query(
    session,
    query: dict,
    params: dict,
    formatter,
    completeness_verified: bool,
    completeness_reason: str,
    collected: dict[str, list[dict]] | None = None,
) -> bool:
    # CSV and JSON are redirected to files, so only the data goes to stdout.
    data_only = formatter in (format_json, format_csv)
    with _chatter(data_only):
        print_query_header(query)
    stmt = first_cypher_statement(query["cypher"])
    try:
        rows = run_query(session, stmt, params)
    except Neo4jError as exc:
        print(f"    ERROR: {exc}", file=sys.stderr)
        return False
    if collected is not None:
        collected[query["id"]] = rows
    else:
        _print_rows(rows, formatter)
    with _chatter(data_only):
        if rows:
            print_row_count(query, rows)
        else:
            print_empty_query_result(query, completeness_verified, completeness_reason)
    return True


def _print_rows(rows: list[dict], formatter) -> None:
    if formatter is format_csv:
        print(formatter(rows), end="")
    elif formatter is format_json or rows:
        print(formatter(rows))


def _chatter(data_only: bool):
    """Send banners and counts to stderr when stdout carries data."""
    return contextlib.redirect_stdout(sys.stderr) if data_only else contextlib.nullcontext()


# ── CLI Entry Point ───────────────────────────────────────────────────────────


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Rootstock Query Runner - execute Cypher queries against a Neo4j graph",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # List all available queries
  rootstock-graph-query --list

  # Run query 01 (default: table output)
  rootstock-graph-query --run 01

  # Run with a parameter
  rootstock-graph-query --run 11 --param target_service=kTCCServiceCamera

  # Output as JSON
  rootstock-graph-query --run 21 --format json

  # Output as CSV and pipe to file
  rootstock-graph-query --run 16 --format csv > tcc-audit.csv

  # Run all queries sequentially
  rootstock-graph-query --run all
""",
    )

    from ..neo4j import add_neo4j_args

    add_neo4j_args(parser)
    parser.add_argument("--list", action="store_true", help="List all queries with metadata")
    parser.add_argument("--run", metavar="ID|all", help="Run a query by ID or 'all'")
    parser.add_argument(
        "--param",
        metavar="key=value",
        action="append",
        default=[],
        help="Query parameter (repeatable, e.g. --param min_permissions=5)",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json", "csv"],
        default="table",
        help=(
            "Output format (default: table). csv puts an apostrophe before cells that "
            "start with = + - @ unless they are plain numbers. With several queries, json "
            "prints one object keyed by query id and csv one table per query with rows, "
            "separated by an empty line"
        ),
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colour output")
    return parser


def _run_cli_command(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not args.list and not args.run:
        parser.print_help()
        return 0

    queries = discover_queries()
    if not queries:
        print(f"No .cypher files found in {QUERIES_DIR}", file=sys.stderr)
        return 1

    if args.list:
        cmd_list(queries, use_colour=not args.no_color)
        if not args.run:
            return 0

    if args.run:
        from ..neo4j import connect_from_args

        try:
            params = {**DEFAULT_PARAMS, **_parse_params(args.param)}
        except ValueError as exc:
            parser.error(terminal_safe(exc))

        driver = connect_from_args(args)
        exit_code = cmd_run(driver, queries, args.run, params, args.format)
        driver.close()
        return exit_code
    return 0


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    return _run_cli_command(args, parser)


if __name__ == "__main__":
    sys.exit(main())
