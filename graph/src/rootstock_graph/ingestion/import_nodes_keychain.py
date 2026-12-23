"""import_nodes_keychain.py - Keychain item import."""

from __future__ import annotations

from neo4j import Session

from ..host_identity import Host, keychain_natural_key
from ..models import KeychainItemData


def _keychain_sensitivity(kind: str, service: str | None) -> str:
    """Classify keychain item sensitivity based on kind and service patterns."""
    svc = (service or "").lower()
    if kind == "key":
        return "critical"
    if kind == "certificate":
        return "high"
    if "ssh" in svc or "private" in svc:
        return "critical"
    if kind == "internet_password":
        return "medium"
    return "low"


def import_keychain_items(
    session: Session,
    items: list[KeychainItemData],
    scan_id: str | None = None,
    *,
    host: Host,
) -> tuple[int, int]:
    """
    MERGE Keychain_Item nodes and CAN_READ_KEYCHAIN relationships.

    CAN_READ_KEYCHAIN is created when an Application's bundle_id appears in
    a keychain item's trusted_apps list (i.e., the app is explicitly granted
    access without prompting the user).

    Returns (keychain_item_nodes, can_read_keychain_edges).
    """
    if not items:
        return 0, 0

    records = _keychain_item_records(items, host)
    _merge_keychain_item_nodes(session, records)
    edges = _link_can_read_keychain_edges(session, records, scan_id)
    return len(records), edges


def _keychain_item_records(items: list[KeychainItemData], host: Host) -> list[dict[str, object]]:
    return [
        host.stamp(
            {
                "label": item.label,
                "kind": item.kind,
                "service": item.service,
                "access_group": item.access_group,
                "trusted_apps": item.trusted_apps,
                "sensitivity": _keychain_sensitivity(item.kind, item.service),
            },
            keychain_natural_key(item.kind, item.label, item.service, item.access_group),
        )
        for item in items
    ]


def _merge_keychain_item_nodes(
    session: Session,
    records: list[dict[str, object]],
) -> None:
    session.run(
        """
        UNWIND $records AS r
        MERGE (k:Keychain_Item {node_key: r.node_key})
        SET k.host_key     = r.host_key,
            k.hostname     = r.hostname,
            k.label        = r.label,
            k.kind         = r.kind,
            k.service      = r.service,
            k.access_group = r.access_group,
            k.sensitivity  = r.sensitivity
        """,
        records=records,
    )


def _link_can_read_keychain_edges(
    session: Session,
    records: list[dict[str, object]],
    scan_id: str | None,
) -> int:
    result = session.run(
        """
        UNWIND $records AS r
        WITH r WHERE size(r.trusted_apps) > 0
        UNWIND r.trusted_apps AS bundle_id
        MATCH (a:Application {bundle_id: bundle_id})
        WHERE $scan_id IS NULL OR a.scan_id = $scan_id
        MATCH (k:Keychain_Item {node_key: r.node_key})
        MERGE (a)-[rel:CAN_READ_KEYCHAIN]->(k)
        RETURN count(rel) AS n
        """,
        records=records,
        scan_id=scan_id,
    )
    return result.single()["n"]
