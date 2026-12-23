"""import_nodes_security.py - Security infrastructure node imports."""

from __future__ import annotations

import json
import logging

from neo4j import Session

from ..host_identity import Host
from ..models import (
    LocalGroupData,
    RemoteAccessServiceData,
    FirewallStatusData,
    LoginSessionData,
    AuthorizationRightData,
    AuthorizationPluginData,
    SystemExtensionData,
)

logger = logging.getLogger(__name__)

# Service-to-group mapping for ACCESSIBLE_BY edge inference.
_REMOTE_ACCESS_GROUP_MAP = [
    {"svc_name": "ssh", "group_name": "com.apple.access_ssh"},
    {"svc_name": "screen_sharing", "group_name": "com.apple.access_screensharing"},
]

_FIREWALL_POLICY_NAME = "default"


def import_local_groups(
    session: Session, groups: list[LocalGroupData], scan_id: str, *, host: Host
) -> tuple[int, int]:
    """
    MERGE LocalGroup nodes and MEMBER_OF relationships from User → LocalGroup.

    Returns (group_nodes, member_of_edges).
    """
    if not groups:
        return 0, 0

    records = [
        host.stamp(
            {
                "name": g.name,
                "gid": g.gid,
                "members": [{"name": name, "node_key": host.node_key(name)} for name in g.members],
            },
            g.name,
        )
        for g in groups
    ]

    # MERGE LocalGroup nodes
    session.run(
        """
        UNWIND $records AS r
        MERGE (g:LocalGroup {node_key: r.node_key})
        SET g.host_key = r.host_key,
            g.hostname = r.hostname,
            g.name = r.name,
            g.gid = CASE WHEN r.gid > 0 THEN r.gid ELSE coalesce(g.gid, r.gid) END
        """,
        records=records,
    )

    # MEMBER_OF: User → LocalGroup
    result = session.run(
        """
        UNWIND $records AS r
        WITH r WHERE size(r.members) > 0
        UNWIND r.members AS member
        MATCH (g:LocalGroup {node_key: r.node_key})
        MERGE (u:User {node_key: member.node_key})
        SET u.name = member.name, u.host_key = r.host_key, u.hostname = r.hostname
        MERGE (u)-[rel:MEMBER_OF {scan_id: $scan_id}]->(g)
        RETURN count(rel) AS n
        """,
        records=records,
        scan_id=scan_id,
    )
    edges = result.single()["n"]

    return len(groups), edges


def import_remote_access_services(
    session: Session, services: list[RemoteAccessServiceData], scan_id: str, *, host: Host
) -> tuple[int, int]:
    """
    MERGE RemoteAccessService nodes and ACCESSIBLE_BY edges from service to Users
    via group membership (com.apple.access_ssh / com.apple.access_screensharing).

    Returns (service_nodes, accessible_by_edges).
    """
    if not services:
        return 0, 0

    records = _remote_access_service_records(services, host)
    _merge_remote_access_service_nodes(session, records)
    enabled = [s.service for s in services if s.enabled]
    total_edges = _link_remote_access_edges(session, enabled, scan_id, host)
    return len(services), total_edges


def _remote_access_service_records(
    services: list[RemoteAccessServiceData],
    host: Host,
) -> list[dict]:
    records = [
        {
            "service": service.service,
            "enabled": service.enabled,
            "port": service.port,
            # Stored as config_json (not config) because Neo4j doesn't support
            # map properties. Cypher queries must use s.config_json, not s.config.
            "config_json": json.dumps(service.config) if service.config else "{}",
        }
        for service in services
    ]
    return [host.stamp(record, str(record["service"])) for record in records]


def _merge_remote_access_service_nodes(
    session: Session,
    records: list[dict],
) -> None:
    session.run(
        """
        UNWIND $records AS r
        MERGE (s:RemoteAccessService {node_key: r.node_key})
        SET s.host_key    = r.host_key,
            s.hostname    = r.hostname,
            s.service     = r.service,
            s.enabled     = r.enabled,
            s.port        = r.port,
            s.config_json = r.config_json
        """,
        records=records,
    )


def _link_remote_access_edges(
    session: Session, enabled: list[str], scan_id: str, host: Host
) -> int:
    mappings = [
        {
            **mapping,
            "service_node_key": host.node_key(mapping["svc_name"]),
            "group_node_key": host.node_key(mapping["group_name"]),
        }
        for mapping in _REMOTE_ACCESS_GROUP_MAP
    ]
    # Earlier scans of this Mac share the node, so "enabled" and membership are this scan's.
    result = session.run(
        """
        UNWIND $mappings AS m
        WITH m WHERE m.svc_name IN $enabled
        MATCH (s:RemoteAccessService {node_key: m.service_node_key})
        MATCH (u:User)-[mo:MEMBER_OF]->(:LocalGroup {node_key: m.group_node_key})
        WHERE mo.scan_id = $scan_id
        MERGE (s)-[rel:ACCESSIBLE_BY {scan_id: $scan_id}]->(u)
        RETURN count(rel) AS n
        """,
        mappings=mappings,
        enabled=enabled,
        scan_id=scan_id,
    )
    return result.single()["n"]


def import_firewall_status(
    session: Session,
    statuses: list[FirewallStatusData],
    scan_id: str | None = None,
    *,
    host: Host,
) -> tuple[int, int]:
    """
    MERGE FirewallPolicy node and HAS_FIREWALL_RULE edges to Applications.

    Returns (firewall_nodes, has_firewall_rule_edges).
    """
    if not statuses:
        return 0, 0

    fw_records = [
        host.stamp(record, _FIREWALL_POLICY_NAME) for record in _firewall_policy_records(statuses)
    ]

    session.run(
        """
        UNWIND $records AS r
        MERGE (f:FirewallPolicy {node_key: r.node_key})
        SET f.host_key      = r.host_key,
            f.hostname      = r.hostname,
            f.name          = r.name,
            f.enabled       = r.enabled,
            f.stealth_mode  = r.stealth_mode,
            f.allow_signed  = r.allow_signed,
            f.allow_built_in = r.allow_built_in
        """,
        records=fw_records,
    )

    rule_records = _firewall_rule_records(statuses)
    if not rule_records:
        return len(statuses), 0

    edges = _import_firewall_rule_edges(session, rule_records, scan_id, host)
    return len(statuses), edges


def _firewall_policy_records(statuses: list[FirewallStatusData]) -> list[dict]:
    return [
        {
            "name": _FIREWALL_POLICY_NAME,
            "enabled": status.enabled,
            "stealth_mode": status.stealth_mode,
            "allow_signed": status.allow_signed,
            "allow_built_in": status.allow_built_in,
        }
        for status in statuses
    ]


def _firewall_rule_records(statuses: list[FirewallStatusData]) -> list[dict]:
    return [
        {
            "bundle_id": rule.bundle_id,
            "allow_incoming": rule.allow_incoming,
        }
        for status in statuses
        for rule in status.app_rules
    ]


def _import_firewall_rule_edges(
    session: Session,
    records: list[dict],
    scan_id: str | None,
    host: Host,
) -> int:
    result = session.run(
        """
        UNWIND $records AS r
        MATCH (a:Application {bundle_id: r.bundle_id})
        WHERE $scan_id IS NULL OR a.scan_id = $scan_id
        MATCH (f:FirewallPolicy {node_key: $policy_node_key})
        MERGE (a)-[rel:HAS_FIREWALL_RULE]->(f)
        SET rel.allow_incoming = r.allow_incoming
        RETURN count(rel) AS n
        """,
        records=records,
        policy_node_key=host.node_key(_FIREWALL_POLICY_NAME),
        scan_id=scan_id,
    )
    return result.single()["n"]


def import_login_sessions(
    session: Session,
    sessions: list[LoginSessionData],
    host: Host,
    scan_id: str | None = None,
) -> tuple[int, int]:
    """
    MERGE LoginSession nodes and HAS_SESSION relationships from User → LoginSession.

    Returns (session_nodes, has_session_edges).
    """
    if not sessions:
        return 0, 0

    records = [
        host.stamp(
            {
                "username": s.username,
                "user_node_key": host.node_key(s.username),
                "terminal": s.terminal,
                "login_time": s.login_time,
                "session_type": s.session_type,
            },
            s.terminal,
        )
        for s in sessions
    ]

    # MERGE LoginSession nodes (one per terminal of a Mac)
    session.run(
        """
        UNWIND $records AS r
        MERGE (s:LoginSession {node_key: r.node_key})
        SET s.host_key     = r.host_key,
            s.hostname     = r.hostname,
            s.terminal     = r.terminal,
            s.username     = r.username,
            s.login_time   = r.login_time,
            s.session_type = r.session_type
        """,
        records=records,
    )

    # HAS_SESSION: User → LoginSession
    result = session.run(
        """
        UNWIND $records AS r
        MATCH (s:LoginSession {node_key: r.node_key})
        MERGE (u:User {node_key: r.user_node_key})
        SET u.name = r.username, u.host_key = r.host_key, u.hostname = r.hostname
        MERGE (u)-[rel:HAS_SESSION]->(s)
        SET rel.scan_id = $scan_id
        RETURN count(rel) AS n
        """,
        records=records,
        scan_id=scan_id,
    )
    edges = result.single()["n"]

    return len(sessions), edges


def import_authorization_rights(
    session: Session, rights: list[AuthorizationRightData], *, host: Host
) -> int:
    """MERGE AuthorizationRight nodes. Returns count."""
    if not rights:
        return 0

    records = [
        host.stamp(
            {
                "name": r.name,
                "rule": r.rule,
                "allow_root": r.allow_root,
                "require_authentication": r.require_authentication,
            },
            r.name,
        )
        for r in rights
    ]

    session.run(
        """
        UNWIND $records AS r
        MERGE (ar:AuthorizationRight {node_key: r.node_key})
        SET ar.host_key               = r.host_key,
            ar.hostname               = r.hostname,
            ar.name                   = r.name,
            ar.rule                   = r.rule,
            ar.allow_root             = r.allow_root,
            ar.require_authentication = r.require_authentication
        """,
        records=records,
    )
    return len(records)


def import_authorization_plugins(
    session: Session, plugins: list[AuthorizationPluginData], *, host: Host
) -> int:
    """MERGE AuthorizationPlugin nodes. Returns count."""
    if not plugins:
        return 0

    records = [
        host.stamp({"name": p.name, "path": p.path, "team_id": p.team_id}, p.name) for p in plugins
    ]

    session.run(
        """
        UNWIND $records AS r
        MERGE (ap:AuthorizationPlugin {node_key: r.node_key})
        SET ap.host_key = r.host_key,
            ap.hostname = r.hostname,
            ap.name    = r.name,
            ap.path    = r.path,
            ap.team_id = r.team_id
        """,
        records=records,
    )
    return len(records)


def import_system_extensions(
    session: Session,
    extensions: list[SystemExtensionData],
    *,
    host: Host,
    scan_id: str | None = None,
) -> int:
    """MERGE SystemExtension nodes. Returns count."""
    if not extensions:
        return 0

    records = [
        host.stamp(
            {
                "identifier": e.identifier,
                "team_id": e.team_id,
                "extension_type": e.extension_type,
                "enabled": e.enabled,
                "subscribed_events": e.subscribed_events,
            },
            e.identifier,
        )
        for e in extensions
    ]

    session.run(
        """
        UNWIND $records AS r
        MERGE (se:SystemExtension {node_key: r.node_key})
        SET se.host_key           = r.host_key,
            se.hostname           = r.hostname,
            se.identifier         = r.identifier,
            se.team_id            = r.team_id,
            se.extension_type     = r.extension_type,
            se.enabled            = r.enabled,
            se.subscribed_events  = r.subscribed_events
        """,
        records=records,
    )
    _link_extensions_to_computer(session, records, host, scan_id)
    return len(records)


def _link_extensions_to_computer(
    session: Session, records: list[dict[str, object]], host: Host, scan_id: str | None
) -> None:
    """A rescan drops this edge with the scan, so a removed extension stops counting."""
    session.run(
        """
        UNWIND $records AS r
        MATCH (se:SystemExtension {node_key: r.node_key})
        MATCH (c:Computer {computer_key: $computer_key})
        MERGE (se)-[f:FOUND_ON]->(c)
        SET f.scan_id = $scan_id
        """,
        records=records,
        computer_key=f"{scan_id}:{host.name}",
        scan_id=scan_id,
    )
