"""
infer_password.py - Infer CAN_CHANGE_PASSWORD edges from admin/sudo privileges.

macOS admin-group members can change any non-admin user's password via
`dscl . -passwd`. Users with SUDO_NOPASSWD ALL can change any user's
password. This is the macOS analog of BloodHound's ForceChangePassword edge.

Edge: User -[:CAN_CHANGE_PASSWORD {inferred: true}]-> User
"""

from __future__ import annotations

from neo4j import Session


def infer(session: Session) -> int:
    """
    Infer CAN_CHANGE_PASSWORD edges from two privilege sources:

    1. Admin group members → all non-admin users (via dscl . -passwd)
    2. SUDO_NOPASSWD ALL holders → all other users (via sudo dscl)

    Returns the total number of edges created or merged. Idempotent.
    """
    # Both ends must belong to one Computer: a database holds the accounts of several
    # Macs and scans, and admin rights on one count for nothing on another.
    # Rule 1: admin group → non-admin users
    r1 = session.run(
        """
        MATCH (admin_user:User)-[m:MEMBER_OF]->(:LocalGroup {name: 'admin'})
        MATCH (c:Computer {scan_id: m.scan_id})
        MATCH (target_user:User)-[:LOCAL_TO]->(c)
        WHERE target_user.name <> admin_user.name
          AND NOT EXISTS {
              MATCH (target_user)-[tm:MEMBER_OF]->(:LocalGroup {name: 'admin'})
              WHERE tm.scan_id = c.scan_id
          }
        MERGE (admin_user)-[r:CAN_CHANGE_PASSWORD]->(target_user)
        SET r.inferred = true, r.reason = 'admin_group_dscl_passwd'
        RETURN count(DISTINCT r) AS n
        """
    )
    n1 = r1.single()["n"]

    # Rule 2: SUDO_NOPASSWD ALL → any other user of the rule's host. Holders are real
    # users: %group rules are expanded to members at import and ALL gets no edge.
    r2 = session.run(
        """
        MATCH (u:User)-[s:SUDO_NOPASSWD]->(sr:SudoersRule)
        WHERE sr.command = 'ALL'
        MATCH (c:Computer {scan_id: s.scan_id})
        MATCH (target:User)-[:LOCAL_TO]->(c)
        WHERE target.name <> u.name
        MERGE (u)-[r:CAN_CHANGE_PASSWORD]->(target)
        SET r.inferred = true, r.reason = 'sudo_nopasswd_dscl'
        RETURN count(DISTINCT r) AS n
        """
    )
    n2 = r2.single()["n"]

    return n1 + n2
