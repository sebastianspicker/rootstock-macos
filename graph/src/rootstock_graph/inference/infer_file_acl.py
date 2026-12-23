"""
infer_file_acl.py - Infer attack paths from file ACL permissions.

Creates edges:
  - (User)-[:CAN_WRITE]->(CriticalFile): user can write a security-critical file
  - (CriticalFile)-[:PROTECTS]->(TCC_Permission|Keychain_Item): file protects security resources
  - (User)-[:CAN_MODIFY_TCC]->(TCC_Permission): transitive - user can write TCC.db → modify any TCC grant

All inferred edges carry {inferred: true} to distinguish from explicit data.
CriticalFile and User nodes belong to one Mac and are shared by its scans, so
CAN_WRITE also carries the scan_id of the Computer it holds on.
"""

from __future__ import annotations

from neo4j import Session


# Scans of one Mac share a CriticalFile node, so every rule reads the permissions
# from the FOUND_ON edge of one scan and only names users of that Computer.
_FILE_ON_HOST = "MATCH (cf:CriticalFile)-[f:FOUND_ON]->(c:Computer)"


def _named_writer_rule(condition: str, name: str) -> str:
    # LOCAL_TO says where the account exists, as the collected one does. It carries no
    # inferred flag: the edge stage deletes flagged edges, and only this import knows it.
    return f"""
        {_FILE_ON_HOST}
        {condition}
        MERGE (u:User {{node_key: c.host_key + '|' + {name}}})
        SET u.name = {name}, u.host_key = c.host_key, u.hostname = c.hostname
        MERGE (u)-[:LOCAL_TO]->(c)
        WITH cf, u, c
        """


def _owner_rule(write_bit: str) -> str:
    return _named_writer_rule(
        f"""WHERE f.is_writable_by_non_root = true
          AND f.owner IS NOT NULL
          AND f.owner <> 'root'
          AND {write_bit}""",
        "f.owner",
    )


_CAN_WRITE_RULES = (
    ("owner_writable", _owner_rule("coalesce(f.is_owner_writable, true)")),
    # An owner without the write bit can change the mode and then write.
    ("owner_chmod", _owner_rule("f.is_owner_writable = false")),
    ("acl_user", _named_writer_rule("UNWIND f.acl_writer_users AS name", "name")),
    (
        "acl_group",
        f"""
        {_FILE_ON_HOST}
        MATCH (u:User)-[:LOCAL_TO]->(c)
        WHERE 'everyone' IN f.acl_writer_groups
           OR EXISTS {{
               MATCH (u)-[m:MEMBER_OF]->(lg:LocalGroup)
               WHERE m.scan_id = c.scan_id AND lg.name IN f.acl_writer_groups
           }}
        """,
    ),
    (
        "group_writable",
        f"""
        {_FILE_ON_HOST}
        WHERE f.is_group_writable = true
          AND f.group_name IS NOT NULL
        MATCH (u:User)-[m:MEMBER_OF]->(:LocalGroup {{name: f.group_name, host_key: c.host_key}})
        WHERE m.scan_id = c.scan_id
        """,
    ),
    (
        "world_writable",
        f"""
        {_FILE_ON_HOST}
        WHERE f.is_world_writable = true
        MATCH (u:User)-[:LOCAL_TO]->(c)
        """,
    ),
)


def infer(session: Session) -> int:
    """
    Infer file-ACL-based attack paths. Returns total edges created.
    Idempotent: uses MERGE, safe to re-run.
    """
    total = 0

    _remove_inferred_edges(session)
    total += _infer_can_write_edges(session)
    total += _infer_tcc_protection_edges(session)
    total += _infer_keychain_protection_edges(session)
    total += _infer_can_modify_tcc_edges(session)

    return total


def _remove_inferred_edges(session: Session) -> None:
    # The file facts change between scans; CAN_INJECT_SHELL is rebuilt by
    # infer_shell_hooks, which runs next.
    session.run(
        """
        MATCH ()-[r:CAN_WRITE|CAN_MODIFY_TCC|CAN_INJECT_SHELL {inferred: true}]->()
        DELETE r
        """
    )


def _infer_tcc_protection_edges(session: Session) -> int:
    result = session.run(
        """
        MATCH (cf:CriticalFile)
        WHERE cf.category = 'tcc_database'
        MATCH (perm:TCC_Permission)
        MERGE (cf)-[r:PROTECTS]->(perm)
        SET r.inferred = true
        RETURN count(r) AS n
        """
    )
    return result.single()["n"]


def _infer_keychain_protection_edges(session: Session) -> int:
    result = session.run(
        """
        MATCH (cf:CriticalFile)
        WHERE cf.category = 'keychain'
        MATCH (kc:Keychain_Item)
        WHERE kc.host_key = cf.host_key
        MERGE (cf)-[r:PROTECTS]->(kc)
        SET r.inferred = true
        RETURN count(r) AS n
        """
    )
    return result.single()["n"]


def _infer_can_modify_tcc_edges(session: Session) -> int:
    result = session.run(
        """
        MATCH (u:User)-[:CAN_WRITE]->(cf:CriticalFile {category: 'tcc_database'})
        WITH u, collect(DISTINCT cf.path) AS tcc_paths
        MATCH (perm:TCC_Permission)
        MERGE (u)-[r:CAN_MODIFY_TCC]->(perm)
        SET r.inferred = true,
            r.via_paths = tcc_paths
        RETURN count(r) AS n
        """
    )
    return result.single()["n"]


def _infer_can_write_edges(session: Session) -> int:
    total = 0
    for reason, match_clause in _CAN_WRITE_RULES:
        result = session.run(
            f"""
            {match_clause}
            MERGE (u)-[r:CAN_WRITE {{scan_id: c.scan_id}}]->(cf)
            SET r.inferred = true,
                r.reason = $reason
            RETURN count(DISTINCT r) AS n
            """,
            reason=reason,
        )
        total += result.single()["n"]
    return total
