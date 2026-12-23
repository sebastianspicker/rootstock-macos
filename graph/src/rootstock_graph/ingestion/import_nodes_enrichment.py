"""import_nodes_enrichment.py - Enrichment node imports (processes, ACLs, user details, bluetooth)."""

from __future__ import annotations

import logging

from neo4j import Session

from ..host_identity import Host
from ..models import (
    RunningProcessData,
    FileACLData,
    UserDetailData,
    BluetoothDeviceData,
)
from .acl_entries import acl_writers

logger = logging.getLogger(__name__)


def mode_digit_allows_write(mode: str, index: int) -> bool:
    """Return whether the octal mode digit at ``index`` grants write access."""
    trimmed = mode.zfill(3)[-3:]  # "%o" drops leading zeros: 0o022 is "22"
    if len(trimmed) != 3 or not trimmed[index].isdigit():
        return False
    return int(trimmed[index]) in {2, 3, 6, 7}


def import_running_processes(
    session: Session, processes: list[RunningProcessData], scan_id: str | None = None
) -> int:
    """
    Set is_running = true on Application nodes matching running processes.
    Sets is_running = false on all remaining Application nodes.
    Returns count of applications flagged as running.
    """
    count = 0

    if processes:
        bundle_ids = list({p.bundle_id for p in processes if p.bundle_id})
        if bundle_ids:
            result = session.run(
                """
                UNWIND $bundle_ids AS bid
                MATCH (a:Application {bundle_id: bid})
                WHERE $scan_id IS NULL OR a.scan_id = $scan_id
                SET a.is_running = true
                RETURN count(a) AS n
                """,
                bundle_ids=bundle_ids,
                scan_id=scan_id,
            )
            count = result.single()["n"]

    # Initialize remaining apps to false (not null)
    session.run(
        """
        MATCH (a:Application)
        WHERE a.is_running IS NULL
          AND ($scan_id IS NULL OR a.scan_id = $scan_id)
        SET a.is_running = false
        """,
        scan_id=scan_id,
    )

    return count


def _file_acl_record(f: FileACLData) -> dict[str, object]:
    writer_users, writer_groups = acl_writers(f.acl_entries)
    return {
        "path": f.path,
        "owner": f.owner,
        "group_name": f.group,
        "mode": f.mode,
        "acl_entries": f.acl_entries,
        "acl_writer_users": writer_users,
        "acl_writer_groups": writer_groups,
        "is_sip_protected": f.is_sip_protected,
        "is_writable_by_non_root": f.is_writable_by_non_root,
        "is_owner_writable": mode_digit_allows_write(f.mode, 0),
        "is_group_writable": mode_digit_allows_write(f.mode, 1),
        "is_world_writable": mode_digit_allows_write(f.mode, 2),
        "category": f.category,
    }


# Scans of one Mac share the node, so what one scan recorded lives on its FOUND_ON edge.
_LINK_FILES_TO_HOST = """
    UNWIND $records AS r
    MATCH (cf:CriticalFile {node_key: r.node_key})
    MATCH (c:Computer {computer_key: $computer_key})
    MERGE (cf)-[f:FOUND_ON {scan_id: $scan_id}]->(c)
    SET f.owner = r.owner,
        f.mode = r.mode,
        f.group_name = r.group_name,
        f.acl_writer_users = r.acl_writer_users,
        f.acl_writer_groups = r.acl_writer_groups,
        f.is_owner_writable = r.is_owner_writable,
        f.is_writable_by_non_root = r.is_writable_by_non_root,
        f.is_group_writable = r.is_group_writable,
        f.is_world_writable = r.is_world_writable
    """


def import_file_acls(
    session: Session,
    file_acls: list[FileACLData],
    host: Host,
    scan_id: str | None = None,
) -> int:
    """
    Import CriticalFile nodes from file ACL data and link them to the scan's Computer.
    Returns count of nodes created/merged.
    """
    if not file_acls:
        return 0

    records = [host.stamp(_file_acl_record(f), f.path) for f in file_acls]

    result = session.run(
        """
        UNWIND $records AS r
        MERGE (cf:CriticalFile {node_key: r.node_key})
        SET cf.host_key = r.host_key,
            cf.hostname = r.hostname,
            cf.path = r.path,
            cf.owner = r.owner,
            cf.group_name = r.group_name,
            cf.mode = r.mode,
            cf.acl_entries = r.acl_entries,
            cf.acl_writer_users = r.acl_writer_users,
            cf.acl_writer_groups = r.acl_writer_groups,
            cf.is_owner_writable = r.is_owner_writable,
            cf.is_sip_protected = r.is_sip_protected,
            cf.is_writable_by_non_root = r.is_writable_by_non_root,
            cf.is_group_writable = r.is_group_writable,
            cf.is_world_writable = r.is_world_writable,
            cf.category = r.category
        RETURN count(cf) AS n
        """,
        records=records,
    )
    count = result.single()["n"]
    if scan_id is not None:
        session.run(
            _LINK_FILES_TO_HOST,
            records=records,
            computer_key=_computer_key(host.name, scan_id),
            scan_id=scan_id,
        )
    return count


def import_user_details(session: Session, user_details: list[UserDetailData], *, host: Host) -> int:
    """
    Enrich existing User nodes with extended profile data (shell, home_dir, is_hidden).
    Returns count of users enriched.
    """
    if not user_details:
        return 0

    records = [
        host.stamp(
            {
                "name": u.name,
                "shell": u.shell,
                "home_dir": u.home_dir,
                "is_hidden": u.is_hidden,
                "is_ad_user": u.is_ad_user,
            },
            u.name,
        )
        for u in user_details
    ]

    result = session.run(
        """
        UNWIND $records AS r
        MERGE (u:User {node_key: r.node_key})
        SET u.host_key = r.host_key,
            u.hostname = r.hostname,
            u.name = r.name,
            u.shell = r.shell,
            u.home_dir = r.home_dir,
            u.is_hidden = r.is_hidden,
            u.is_ad_user = r.is_ad_user
        RETURN count(u) AS n
        """,
        records=records,
    )
    return result.single()["n"]


def import_bluetooth_devices(
    session: Session,
    devices: list[BluetoothDeviceData],
    hostname: str,
    scan_id: str | None = None,
) -> tuple[int, int]:
    """
    MERGE BluetoothDevice nodes and PAIRED_WITH edges to the Computer node.
    Returns (device_count, paired_with_edges).
    """
    if not devices:
        return 0, 0

    records = _bluetooth_device_records(devices)
    _merge_bluetooth_device_nodes(session, records)
    edges = _link_bluetooth_paired_with_edges(
        session,
        records,
        _computer_key(hostname, scan_id),
    )
    return len(devices), edges


def _bluetooth_device_records(
    devices: list[BluetoothDeviceData],
) -> list[dict[str, object]]:
    return [
        {
            "address": device.address,
            "name": device.name,
            "device_type": device.device_type,
            "connected": device.connected,
        }
        for device in devices
    ]


def _merge_bluetooth_device_nodes(
    session: Session,
    records: list[dict[str, object]],
) -> None:
    session.run(
        """
        UNWIND $records AS r
        MERGE (bt:BluetoothDevice {address: r.address})
        SET bt.name        = r.name,
            bt.device_type = r.device_type
        """,
        records=records,
    )


def _computer_key(hostname: str, scan_id: str | None) -> str | None:
    return f"{scan_id}:{hostname}" if scan_id is not None else None


def _link_bluetooth_paired_with_edges(
    session: Session,
    records: list[dict[str, object]],
    computer_key: str | None,
) -> int:
    result = session.run(
        """
        UNWIND $records AS r
        MATCH (bt:BluetoothDevice {address: r.address})
        MATCH (c:Computer {computer_key: $computer_key})
        MERGE (bt)-[rel:PAIRED_WITH]->(c)
        SET rel.connected = r.connected
        RETURN count(rel) AS n
        """,
        records=records,
        computer_key=computer_key,
    )
    return result.single()["n"]
