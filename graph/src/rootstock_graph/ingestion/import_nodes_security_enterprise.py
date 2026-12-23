"""import_nodes_security_enterprise.py - AD binding and Kerberos artifact imports."""

from __future__ import annotations

import logging

from neo4j import Session

from ..host_identity import Host
from ..models import ADBindingData, KerberosArtifactData

logger = logging.getLogger(__name__)


def import_ad_binding(
    session: Session,
    ad_binding: ADBindingData | None,
    host: Host,
    scan_id: str | None = None,
) -> tuple[int, int]:
    """
    Enrich Computer node with AD binding properties, create ADGroup nodes
    and MAPPED_TO edges from ADGroup → LocalGroup.

    Returns (adgroup_nodes, mapped_to_edges).
    """
    if ad_binding is None or not ad_binding.is_bound:
        return 0, 0

    computer_key = _computer_key(host.name, scan_id)
    _enrich_computer_ad_binding(session, ad_binding, computer_key)
    _link_ad_users_to_computer(session, computer_key)

    if not ad_binding.group_mappings:
        return 0, 0

    records = _ad_group_mapping_records(ad_binding, host)
    _merge_ad_group_nodes(session, records)
    edges = _link_ad_group_mappings(session, records, scan_id)
    return len(ad_binding.group_mappings), edges


def _enrich_computer_ad_binding(
    session: Session,
    ad_binding: ADBindingData,
    computer_key: str | None,
) -> None:
    session.run(
        """
        MATCH (c:Computer {computer_key: $computer_key})
        SET c.ad_bound = true,
            c.ad_realm = $realm,
            c.ad_forest = $forest,
            c.ad_computer_account = $computer_account,
            c.ad_ou = $ou,
            c.ad_preferred_dc = $preferred_dc
        """,
        computer_key=computer_key,
        realm=ad_binding.realm,
        forest=ad_binding.forest,
        computer_account=ad_binding.computer_account,
        ou=ad_binding.organizational_unit,
        preferred_dc=ad_binding.preferred_dc,
    )


def _link_ad_users_to_computer(session: Session, computer_key: str | None) -> None:
    """Link this Mac's AD users to the Computer of this scan.

    Uses the same evidence as import_local_to (a session, this scan's group membership
    or launch-item RUNS_AS) plus an existing LOCAL_TO edge.
    """
    session.run(
        """
        MATCH (c:Computer {computer_key: $computer_key, ad_bound: true})
        MATCH (u:User {is_ad_user: true, host_key: c.host_key})
        WHERE (u)-[:LOCAL_TO]->(c)
           OR EXISTS { MATCH (u)-[:HAS_SESSION {scan_id: c.scan_id}]->(:LoginSession) }
           OR EXISTS { MATCH (u)-[m:MEMBER_OF]->(:LocalGroup) WHERE m.scan_id = c.scan_id }
           OR EXISTS {
               MATCH (:Application {scan_id: c.scan_id})-[:PERSISTS_VIA]->(:LaunchItem)
                     -[:RUNS_AS {scan_id: c.scan_id}]->(u)
           }
        MERGE (u)-[:AD_USER_OF]->(c)
        """,
        computer_key=computer_key,
    )


def _ad_group_mapping_records(ad_binding: ADBindingData, host: Host) -> list[dict[str, str]]:
    return [
        {
            "ad_group": m.ad_group,
            "local_group_node_key": host.node_key(m.local_group),
        }
        for m in ad_binding.group_mappings
    ]


def _merge_ad_group_nodes(
    session: Session,
    records: list[dict[str, str]],
) -> None:
    session.run(
        """
        UNWIND $records AS r
        MERGE (ag:ADGroup {name: r.ad_group})
        """,
        records=records,
    )


def _link_ad_group_mappings(
    session: Session,
    records: list[dict[str, str]],
    scan_id: str | None,
) -> int:
    result = session.run(
        """
        UNWIND $records AS r
        MATCH (ag:ADGroup {name: r.ad_group})
        MATCH (lg:LocalGroup {node_key: r.local_group_node_key})
        MERGE (ag)-[rel:MAPPED_TO]->(lg)
        SET rel.scan_id = $scan_id
        RETURN count(rel) AS n
        """,
        records=records,
        scan_id=scan_id,
    )
    return result.single()["n"]


def _computer_key(hostname: str, scan_id: str | None) -> str | None:
    return f"{scan_id}:{hostname}" if scan_id is not None else None


def _kerberos_artifact_records(
    artifacts: list[KerberosArtifactData],
    host: Host,
) -> list[dict[str, object]]:
    records = [
        {
            "path": a.path,
            "artifact_type": a.artifact_type,
            "owner": a.owner,
            "group": a.group,
            "mode": a.mode,
            "modification_time": a.modification_time,
            "principal_hint": a.principal_hint,
            "is_readable": a.is_readable,
            "is_world_readable": a.is_world_readable,
            "is_group_readable": a.is_group_readable,
            "default_realm": a.default_realm,
            "permitted_enc_types": a.permitted_enc_types,
            "realm_names": a.realm_names,
            "is_forwardable": a.is_forwardable,
        }
        for a in artifacts
    ]
    return [
        {
            **host.stamp(record, str(record["path"])),
            "user_node_key": host.node_key(str(record["principal_hint"])),
        }
        for record in records
    ]


def _import_kerberos_artifact_nodes(
    session: Session,
    records: list[dict[str, object]],
) -> None:
    session.run(
        """
        UNWIND $records AS r
        MERGE (ka:KerberosArtifact {node_key: r.node_key})
        SET ka.host_key           = r.host_key,
            ka.hostname           = r.hostname,
            ka.path               = r.path,
            ka.artifact_type      = r.artifact_type,
            ka.owner              = r.owner,
            ka.group_name         = r.group,
            ka.mode               = r.mode,
            ka.modification_time  = r.modification_time,
            ka.principal_hint     = r.principal_hint,
            ka.is_readable        = r.is_readable,
            ka.is_world_readable  = r.is_world_readable,
            ka.is_group_readable  = r.is_group_readable,
            ka.default_realm      = r.default_realm,
            ka.permitted_enc_types = r.permitted_enc_types,
            ka.realm_names        = r.realm_names,
            ka.is_forwardable     = r.is_forwardable
        """,
        records=records,
    )


def _import_kerberos_found_on_edges(
    session: Session,
    records: list[dict[str, object]],
    computer_key: str | None,
) -> int:
    result = session.run(
        """
        UNWIND $records AS r
        MATCH (ka:KerberosArtifact {node_key: r.node_key})
        MATCH (c:Computer {computer_key: $computer_key})
        MERGE (ka)-[rel:FOUND_ON]->(c)
        RETURN count(rel) AS n
        """,
        records=records,
        computer_key=computer_key,
    )
    return result.single()["n"]


def _import_kerberos_cache_edges(
    session: Session,
    records: list[dict[str, object]],
    scan_id: str | None,
) -> int:
    ccache_records = [r for r in records if r["artifact_type"] == "ccache" and r["principal_hint"]]
    if not ccache_records:
        return 0

    result = session.run(
        """
        UNWIND $records AS r
        MATCH (ka:KerberosArtifact {node_key: r.node_key})
        MERGE (u:User {node_key: r.user_node_key})
        SET u.name = r.principal_hint, u.host_key = r.host_key, u.hostname = r.hostname
        MERGE (u)-[rel:HAS_KERBEROS_CACHE]->(ka)
        SET rel.scan_id = $scan_id
        RETURN count(rel) AS n
        """,
        records=ccache_records,
        scan_id=scan_id,
    )
    return result.single()["n"]


def _import_keytab_edges(
    session: Session,
    records: list[dict[str, object]],
    computer_key: str | None,
) -> int:
    keytab_records = [r for r in records if r["artifact_type"] == "keytab"]
    if not keytab_records:
        return 0

    result = session.run(
        """
        UNWIND $records AS r
        MATCH (ka:KerberosArtifact {node_key: r.node_key})
        MATCH (c:Computer {computer_key: $computer_key})
        MERGE (c)-[rel:HAS_KEYTAB]->(ka)
        RETURN count(rel) AS n
        """,
        records=keytab_records,
        computer_key=computer_key,
    )
    return result.single()["n"]


def import_kerberos_artifacts(
    session: Session,
    artifacts: list[KerberosArtifactData],
    host: Host,
    scan_id: str | None = None,
) -> tuple[int, int, int, int]:
    """
    MERGE KerberosArtifact nodes and create:
    - FOUND_ON edges (KerberosArtifact → Computer)
    - HAS_KERBEROS_CACHE edges (User → KerberosArtifact) for ccache with principal_hint
    - HAS_KEYTAB edges (Computer → KerberosArtifact) for keytab type

    Returns (artifact_nodes, found_on_edges, has_kerberos_cache_edges, has_keytab_edges).
    """
    if not artifacts:
        return 0, 0, 0, 0

    records = _kerberos_artifact_records(artifacts, host)
    computer_key = _computer_key(host.name, scan_id)
    _import_kerberos_artifact_nodes(session, records)
    found_on = _import_kerberos_found_on_edges(session, records, computer_key)
    has_cache = _import_kerberos_cache_edges(session, records, scan_id)
    has_keytab = _import_keytab_edges(session, records, computer_key)

    return len(artifacts), found_on, has_cache, has_keytab
