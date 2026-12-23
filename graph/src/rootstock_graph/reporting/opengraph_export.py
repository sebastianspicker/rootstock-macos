#!/usr/bin/env python3
"""
rootstock-graph-opengraph-export - Export Rootstock graph data as OpenGraph JSON.

The default output is read by the Rootstock viewer. ``--format bloodhound``
writes BloodHound CE's OpenGraph ingest format instead; upload it via
Administration > File Ingest > Upload.

Usage:
    rootstock-graph-opengraph-export --neo4j bolt://localhost:7687 --output rootstock-opengraph.json
    rootstock-graph-opengraph-export --output bloodhound.json --format bloodhound
    rootstock-graph-opengraph-export --neo4j bolt://localhost:7687 --output cross.json --cross-domain
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from neo4j import Query

from ..constants import NODE_KEY_PROPERTY
from ..host_identity import NATURAL_KEY_PROPERTY
from ..ingestion.output_files import check_destination, write_atomic
from .opengraph_bloodhound import to_bloodhound
from .opengraph_ids import NodeIds
from .opengraph_mapping import (
    EDGE_TYPE_MAP,
    NODE_TYPE_MAP,
    map_edge_for_opengraph,
    map_node_for_opengraph,
    primary_label,
)
from ..neo4j import add_neo4j_args, connect_from_args


# ── Export functions ─────────────────────────────────────────────────────────


INTERACTIVE_EXPORT_TIMEOUT = 5.0
IDENTITY_PROPERTIES = sorted(
    set(NODE_KEY_PROPERTY.values())
    | set(NATURAL_KEY_PROPERTY.values())
    | {"id", "host_key", "scan_id"}
    | {"name", "label", "kind", "app_key", "computer_key", "profile_key", "bundle_id", "hostname"}
)


def _export_query(session, text, maximum_records, **parameters):
    if maximum_records is not None:
        text += " LIMIT $maximum_records"
        parameters["maximum_records"] = maximum_records
        return session.run(Query(text, timeout=INTERACTIVE_EXPORT_TIMEOUT), **parameters)
    return session.run(text, **parameters)


def _endpoint_properties(value):
    # Key/value pairs preserve absent keys, unlike literal Cypher map projections.
    return dict(value)


def export_nodes(
    session,
    hostname: str,
    maximum_records: int | None = None,
    ids: NodeIds | None = None,
) -> list[dict]:
    """Export all graph nodes as OpenGraph node objects (single query)."""
    known_labels = list(NODE_TYPE_MAP.keys())
    result = _export_query(
        session,
        """
        MATCH (n)
        WHERE any(l IN labels(n) WHERE l IN $known_labels)
        RETURN n, labels(n) AS labels, elementId(n) AS element_id
        """,
        maximum_records,
        known_labels=known_labels,
    )

    records = list(result)
    ids = ids or NodeIds(hostname)
    ids.add_computers(dict(r["n"]) for r in records if "Computer" in r["labels"])
    nodes = []
    for record in records:
        if maximum_records is not None and len(nodes) >= maximum_records:
            break
        label = primary_label(record["labels"])
        props = dict(record["n"])
        mapped = map_node_for_opengraph(
            hostname, label, props, ids=ids, element_id=record.get("element_id")
        )
        if mapped is not None:
            nodes.append(mapped)

    return nodes


def _repeats_a_right(listed: set[tuple], rel_type: str, edge: dict) -> bool:
    """File rights are stored once per scan; between the same nodes they are one edge."""
    if rel_type not in ("CAN_WRITE", "CAN_INJECT_SHELL"):
        return False
    key = (edge["source"], edge["target"], rel_type)
    repeated = key in listed
    listed.add(key)
    return repeated


def export_edges(
    session,
    hostname: str,
    maximum_records: int | None = None,
    ids: NodeIds | None = None,
) -> list[dict]:
    """Export all graph edges as OpenGraph edge objects (single query)."""
    known_types = list(EDGE_TYPE_MAP.keys())
    result = _export_query(
        session,
        """
        MATCH (s)-[r]->(t)
        WHERE type(r) IN $known_types
        RETURN labels(s) AS src_labels,
               [k IN keys(s) WHERE k IN $identity_properties | [k, s[k]]] AS src,
               labels(t) AS tgt_labels,
               [k IN keys(t) WHERE k IN $identity_properties | [k, t[k]]] AS tgt,
               r AS rel, type(r) AS rel_type,
               elementId(s) AS src_id, elementId(t) AS tgt_id
        """,
        maximum_records,
        known_types=known_types,
        identity_properties=IDENTITY_PROPERTIES,
    )

    edges = []
    listed: set[tuple] = set()
    for record in result:
        if maximum_records is not None and len(edges) >= maximum_records:
            break
        rel_type = record["rel_type"]
        src_label = primary_label(record["src_labels"])
        tgt_label = primary_label(record["tgt_labels"])
        src_props = _endpoint_properties(record["src"])
        tgt_props = _endpoint_properties(record["tgt"])
        rel_props = dict(record["rel"])
        mapped = map_edge_for_opengraph(
            hostname,
            src_label=src_label,
            src_props=src_props,
            tgt_label=tgt_label,
            tgt_props=tgt_props,
            rel_type=rel_type,
            rel_props=rel_props,
            ids=ids,
            element_ids=(record.get("src_id"), record.get("tgt_id")),
        )
        if mapped is not None and not _repeats_a_right(listed, rel_type, mapped):
            edges.append(mapped)

    return edges


def export_cross_domain(session, hostname: str) -> dict:
    """
    Export cross-domain edges matching Rootstock users to AD/Azure users by name.
    Separate file without source_kind to avoid the deletion caveat.

    Emits rs_User nodes and rs_SameIdentity edges that map Rootstock users to
    BloodHound AZUser/User nodes by matching on username. The consuming
    BloodHound instance must already have the AD/Azure nodes loaded.
    """
    from .opengraph_family import export_cross_domain as build_cross_domain_opengraph

    return build_cross_domain_opengraph(session, hostname)


def graph_hostname(session, timeout: float | None = None) -> str:
    """Hostname of the most recent scanned Computer, or a stable fallback."""

    def single(cypher: str):
        return session.run(Query(cypher, timeout=timeout) if timeout else cypher).single()

    row = single(
        "MATCH (c:Computer) WHERE c.hostname IS NOT NULL "
        "RETURN c.hostname AS hostname ORDER BY c.scanned_at DESC LIMIT 1"
    )
    if row and row["hostname"]:
        return str(row["hostname"])
    row = single(
        "MATCH (a:Application) WHERE a.scan_id IS NOT NULL RETURN a.scan_id AS scan_id LIMIT 1"
    )
    return row["scan_id"][:8] if row and row["scan_id"] else "rootstock"


_SCAN_METADATA_KEYS = frozenset(
    {
        "collected_at",
        "imported_at",
        "collector_version",
        "macos_version",
        "import_status",
        "collection_error_count",
        "collection_error_sources",
        "collector_had_full_disk_access",
    }
)


def scan_metadata(session) -> dict:
    """Collection timestamps and coverage of the most recent scan, for the viewer header."""
    result = session.run(
        """
        MATCH (c:Computer)
        RETURN c.scanned_at AS collected_at,
               c.imported_at AS imported_at,
               c.collector_version AS collector_version,
               c.macos_version AS macos_version,
               c.import_status AS import_status,
               c.collection_error_count AS collection_error_count,
               c.collection_error_sources AS collection_error_sources,
               c.elevation_has_fda AS collector_had_full_disk_access
        ORDER BY c.scanned_at DESC
        LIMIT 1
        """
    )
    row = next(iter(result), None)
    if row is None:
        return {}
    return {
        key: value
        for key, value in dict(row).items()
        if key in _SCAN_METADATA_KEYS and value is not None
    }


def build_opengraph(
    session,
    hostname: str,
    *,
    maximum_nodes: int | None = None,
    maximum_edges: int | None = None,
    unassigned: str = "unassigned",
) -> dict:
    """Build the complete OpenGraph JSON structure."""
    ids = NodeIds(unassigned)
    nodes = export_nodes(session, hostname, maximum_nodes, ids)
    # Interactive callers request one sentinel beyond their accepted node count; an
    # overflowing graph is rejected without further queries.
    overflow = maximum_nodes is not None and len(nodes) >= maximum_nodes
    edges = [] if overflow else export_edges(session, hostname, maximum_edges, ids)
    metadata = {} if overflow else scan_metadata(session)
    if ids.keyless:
        print(
            f"WARNING: {len(ids.keyless)} entries have no key. Their IDs follow the database "
            "and change when it is rebuilt.",
            file=sys.stderr,
        )

    return {
        "metadata": {
            "source_kind": "Rootstock",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "hostname": hostname,
            **metadata,
            "node_count": len(nodes),
            "edge_count": len(edges),
        },
        "graph": {
            "nodes": nodes,
            "edges": edges,
        },
    }


# ── CLI ──────────────────────────────────────────────────────────────────────


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Export the Rootstock graph as OpenGraph JSON")
    add_neo4j_args(parser)
    parser.add_argument("--output", "-o", required=True, help="Output JSON file path")
    parser.add_argument(
        "--cross-domain",
        action="store_true",
        help="Export cross-domain edges only (no source_kind)",
    )
    parser.add_argument(
        "--hostname",
        default=None,
        help=(
            "Hostname in the export metadata, and in the IDs of entries whose Mac is unknown "
            "(default there: unassigned). IDs of other entries do not depend on it."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("rootstock", "bloodhound"),
        default="rootstock",
        help="rootstock (default, read by the viewer) or bloodhound (BloodHound CE ingest)",
    )
    args = parser.parse_args()
    if args.cross_domain and args.format == "bloodhound":
        parser.error("--cross-domain cannot be combined with --format bloodhound")
    return args


def main() -> int:
    args = _parse_args()
    output_path = Path(args.output)
    try:
        check_destination(output_path)
    except OSError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    driver = connect_from_args(args)

    with driver.session() as session:
        # Determine hostname from graph data or CLI
        hostname = args.hostname or graph_hostname(session)

        if args.cross_domain:
            data = export_cross_domain(session, hostname)
        else:
            data = build_opengraph(session, hostname, unassigned=args.hostname or "unassigned")

    driver.close()

    if args.format == "bloodhound":
        data = to_bloodhound(data)
    try:
        write_atomic(output_path, json.dumps(data, indent=2) + "\n")
    except OSError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    node_count = len(data["graph"]["nodes"])
    edge_count = len(data["graph"]["edges"])
    print(f"Exported {node_count} nodes, {edge_count} edges to {output_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
