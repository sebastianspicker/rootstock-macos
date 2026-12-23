"""
infer_mdm_overgrant.py - Flag MDM profiles that grant TCC permissions to scripting interpreters.

MDM profiles that grant any TCC permission to Terminal, Python, osascript, or
other scripting interpreters effectively grant attackers unrestricted access
through script injection.

Edge: MDM_Profile -[:MDM_OVERGRANT {inferred: true}]-> TCC_Permission
"""

from __future__ import annotations

from neo4j import Session

from ..constants import SCRIPTING_INTERPRETERS


def infer(session: Session) -> int:
    """
    Infer MDM_OVERGRANT edges from MDM profiles that grant any TCC permission
    to scripting interpreters. Returns edge count. Idempotent.
    """
    result = session.run(
        """
        MATCH (m:MDM_Profile)-[c:CONFIGURES]->(t:TCC_Permission)
        WHERE c.allowed = true
          AND c.bundle_id IN $interpreters
          AND EXISTS { MATCH (m)-[:INSTALLED_ON]->(:Computer) }
        MERGE (m)-[r:MDM_OVERGRANT]->(t)
        SET r.inferred = true,
            r.flagged_bundle_id = c.bundle_id,
            r.reason = 'scripting_interpreter_with_tcc_grant'
        RETURN count(r) AS n
        """,
        interpreters=list(SCRIPTING_INTERPRETERS),
    )
    return result.single()["n"]
