"""
rootstock-graph-report - Rootstock Security Assessment Report Generator.

CLI: rootstock-graph-report --neo4j bolt://localhost:7687 --output report.md
     rootstock-graph-report --neo4j bolt://localhost:7687 --output report.html --format html
     rootstock-graph-report --neo4j bolt://localhost:7687 --output report.md --scan-json scan.json

Architecture:
  1. Connect to Neo4j and run all packaged Cypher queries
  2. Format each result set into a Markdown section
  3. Generate Mermaid diagrams for critical findings
  4. Assemble full report document and write to output file

Implementation split across modules:
  - report_formatters.py: table and section formatters
  - report_assembly.py: report assembly, recommendations, HTML conversion
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from neo4j.exceptions import DriverError, Neo4jError

from ..constants import DEFAULT_PARAMS
from ..ingestion.output_files import refuse_input_overwrite, write_atomic
from ..neo4j import add_neo4j_args, connect_from_args
from .query_runner import discover_queries
from ..cypher import first_cypher_statement, run_query
from .report_assembly import assemble_report
from .report_coverage import coverage_note
from .report_html import markdown_to_html


class ScanMetadataError(RuntimeError):
    """Raised when report metadata cannot be read from scan JSON."""


# ── Query Execution ───────────────────────────────────────────────────────────


def _has_parameters(query: dict) -> bool:
    """Check if a query descriptor declares parameters."""
    return query.get("parameters", "none").lower() != "none"


def run_all_queries(driver) -> dict[str, list[dict] | str]:
    """
    Run all discovered queries, returning results keyed by filename.
    On failure, stores an error string instead of a list.
    """
    queries = discover_queries()
    results: dict[str, list[dict] | str] = {}

    with driver.session() as session:
        for q in queries:
            filename, result = _run_report_query(session, q)
            results[filename] = result

    return results


def _run_report_query(session, query: dict) -> tuple[str, list[dict] | str]:
    filename = query["filename"]
    try:
        statement = first_cypher_statement(query["cypher"])
        params = DEFAULT_PARAMS if _has_parameters(query) else {}
        rows = run_query(session, statement, params)
        print(f"  ✓ {filename}: {len(rows)} rows", file=sys.stderr)
        return filename, rows
    except (DriverError, Neo4jError, TypeError, ValueError) as error:
        print(f"  ✗ {filename}: {error}", file=sys.stderr)
        return filename, "Query failed; see server logs for details."


# ── Scan Metadata ─────────────────────────────────────────────────────────────


def get_scan_metadata_from_neo4j(driver) -> dict:
    """Query Neo4j for node counts and available scan metadata."""
    with driver.session() as session:
        return get_scan_metadata_from_session(session)


def get_scan_metadata_from_session(session) -> dict:
    """Read report metadata from the caller-owned database session."""
    errors = []
    try:
        row = dict(
            session.run("""
            MATCH (a:Application)
            WITH count(a) AS app_count
            OPTIONAL MATCH (g:Application)-[:HAS_TCC_GRANT]->(p:TCC_Permission)
            WITH app_count, count(g) AS tcc_grant_count
            OPTIONAL MATCH (e:Application)-[:HAS_ENTITLEMENT]->(en:Entitlement)
            RETURN app_count, tcc_grant_count, count(en) AS entitlement_count
        """).single()
            or {}
        )
    except (DriverError, Neo4jError) as e:
        print(f"  ⚠ Metadata query failed: {e}", file=sys.stderr)
        errors.append(f"metadata counts: {type(e).__name__}")
        row = {}

    try:
        meta_row = dict(
            session.run("""
            MATCH (c:Computer)
            RETURN c.scan_id AS scan_id,
                   c.hostname AS hostname,
                   c.macos_version AS macos_version,
                   c.collector_version AS collector_version,
                   c.scanned_at AS timestamp,
                   c.elevation_is_root AS is_root,
                   c.elevation_has_fda AS has_fda,
                   c.import_status AS import_status,
                   c.collection_error_count AS collection_error_count,
                   c.collection_error_sources AS collection_error_sources,
                   c.tcc_grants_linked AS tcc_grants_linked,
                   c.tcc_grants_skipped AS tcc_grants_skipped,
                   c.icloud_signed_in AS icloud_signed_in,
                   c.icloud_drive_enabled AS icloud_drive_enabled,
                   c.icloud_keychain_enabled AS icloud_keychain_enabled
            ORDER BY c.scanned_at DESC
            LIMIT 1
        """).single()
            or {}
        )
    except (DriverError, Neo4jError) as e:
        print(f"  ⚠ Scan metadata query failed: {e}", file=sys.stderr)
        errors.append(f"scan metadata: {type(e).__name__}")
        meta_row = {}

    metadata = {**row, **meta_row}
    if errors:
        metadata["_metadata_errors"] = errors
    return metadata


def get_scan_metadata_from_json(json_path: Path) -> dict:
    """Read scan metadata from the original collector JSON file."""
    try:
        data = json.loads(json_path.read_text(encoding="utf-8"))
        elev = data.get("elevation") if isinstance(data.get("elevation"), dict) else {}
        return {
            "scan_id": data.get("scan_id", "unknown"),
            "hostname": data.get("hostname") or "unknown",
            "macos_version": data.get("macos_version", "unknown"),
            "collector_version": data.get("collector_version", "unknown"),
            "timestamp": data.get("timestamp", "unknown"),
            "is_root": elev.get("is_root"),
            "has_fda": elev.get("has_fda"),
            "app_count": len(data.get("applications", [])),
            "tcc_grant_count": len(data.get("tcc_grants", [])),
            "entitlement_count": sum(
                len(a.get("entitlements", [])) for a in data.get("applications", [])
            ),
            "bluetooth_device_count": len(data.get("bluetooth_devices", [])),
            "file_acl_count": len(data.get("file_acls", [])),
            "login_session_count": len(data.get("login_sessions", [])),
            "icloud_signed_in": data.get("icloud_signed_in"),
            "icloud_drive_enabled": data.get("icloud_drive_enabled"),
            "icloud_keychain_enabled": data.get("icloud_keychain_enabled"),
            **_inventory_counts(data),
        }
    except (AttributeError, OSError, TypeError, ValueError) as e:
        raise ScanMetadataError(f"Cannot read scan metadata from {json_path}: {e}") from e


def _inventory_counts(data: dict) -> dict:
    """Host inventory counts and the collector's error sources from the scan JSON."""
    errors = data.get("errors") if isinstance(data.get("errors"), list) else []
    return {
        "process_count": len(data.get("running_processes") or []),
        "network_listener_count": len(data.get("network_listeners") or []),
        "trusted_certificate_count": len(data.get("certificate_trust_settings") or []),
        "browser_extension_count": len(data.get("browser_extensions") or []),
        "installed_package_count": len(data.get("installed_packages") or []),
        "collection_error_sources": sorted(
            {
                str(error.get("source"))
                for error in errors
                if isinstance(error, dict) and not error.get("note")
            }
        ),
    }


# ── CLI ───────────────────────────────────────────────────────────────────────


def main() -> int:
    parser = _parser()
    args = parser.parse_args()

    driver = connect_from_args(args)

    metadata = _report_metadata(args, driver)
    if isinstance(metadata, ScanMetadataError):
        driver.close()
        print(f"Report metadata failed: {metadata}", file=sys.stderr)
        return 1

    print("Running queries…", file=sys.stderr)
    query_results = run_all_queries(driver)
    note = _coverage_or_none(driver, metadata)
    driver.close()

    if _report_query_failures(query_results) or note is None:
        return 1

    print("Assembling report…", file=sys.stderr)
    md = note + assemble_report(query_results, metadata)
    try:
        _write_report(args, md)
    except (ValueError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Rootstock Security Assessment Report Generator")
    add_neo4j_args(parser)
    parser.add_argument("--output", required=True, help="Output report file path")
    parser.add_argument(
        "--format",
        choices=["markdown", "html"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--scan-json",
        help="Optional: path to original scan.json for richer metadata",
    )
    return parser


def _report_metadata(args: argparse.Namespace, driver) -> dict | ScanMetadataError:
    if args.scan_json:
        metadata = _metadata_from_scan_json(Path(args.scan_json))
        if isinstance(metadata, ScanMetadataError):
            return metadata
        return _metadata_in_graph(metadata, driver)

    return _checked_neo4j_metadata(driver)


def _metadata_in_graph(metadata: dict, driver) -> dict | ScanMetadataError:
    """Accept a scan file only for a scan in the graph, and take its import gaps from there."""
    try:
        with driver.session() as session:
            row = session.run(
                """
                MATCH (c:Computer {scan_id: $scan_id})
                RETURN c.hostname AS hostname,
                       c.import_status AS import_status,
                       c.collection_error_count AS collection_error_count,
                       c.tcc_grants_skipped AS tcc_grants_skipped
                LIMIT 1
                """,
                scan_id=metadata["scan_id"],
            ).single()
    except (DriverError, Neo4jError) as error:
        return ScanMetadataError(f"cannot check the scan against the graph: {error}")
    if row is None:
        return ScanMetadataError(f"scan {metadata['scan_id']!r} is not in the graph")
    return {**metadata, **dict(row), "from_scan_file": True}


def _coverage_or_none(driver, metadata: dict) -> str | None:
    try:
        with driver.session() as session:
            return coverage_note(session, metadata)
    except (DriverError, Neo4jError) as error:
        print(f"Coverage query failed: {error}", file=sys.stderr)
        return None


def _metadata_from_scan_json(path: Path) -> dict | ScanMetadataError:
    try:
        return get_scan_metadata_from_json(path)
    except ScanMetadataError as error:
        return error


def _checked_neo4j_metadata(driver) -> dict | ScanMetadataError:
    metadata = get_scan_metadata_from_neo4j(driver)
    if metadata.get("_metadata_errors"):
        return ScanMetadataError(str(metadata.get("_metadata_errors")))
    return metadata


def _report_query_failures(query_results: dict[str, list[dict] | str]) -> bool:
    failures = {
        filename: result for filename, result in query_results.items() if isinstance(result, str)
    }
    if not failures:
        return False

    print("Report query failures:", file=sys.stderr)
    for filename, error in sorted(failures.items()):
        print(f"  {filename}: {error}", file=sys.stderr)
    return True


def _write_report(args: argparse.Namespace, markdown: str) -> None:
    out_path = Path(args.output)
    content = markdown_to_html(markdown) if args.format == "html" else markdown
    refuse_input_overwrite(out_path, (args.scan_json,))
    write_atomic(out_path, content)
    print(f"Report written to {out_path}", file=sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
